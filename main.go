package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type serverInfo struct {
	serverAddr string
	tlsConfig  *tls.Config // nil if TLS is disabled, read-only after parsing
	httpHeader []byte
}

// stringList is a flag.Value collecting a repeatable string flag.
type stringList []string

func (s *stringList) String() string {
	return strings.Join(*s, ",")
}

func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func main() {
	listenAddr := flag.String("b", "127.0.0.1:10809", "Local socks5 listen address")
	//serverURL := flag.String("c", "", "Server URL")
	var serverURL stringList
	flag.Var(&serverURL, "c", "Server URL (can be specified multiple times)")
	flag.Parse()

	//	if *serverURL == "" {
	//		panic("Must run with -c Server URL")
	//	}
	//	si := parseServerURL(*serverURL)
	//	fmt.Println(si)
	if len(serverURL) == 0 {
		panic("Must run with -c Server URL")
	}
	servers := make([]*serverInfo, 0, len(serverURL))
	for _, url := range serverURL {
		si := parseServerURL(url)
		fmt.Println(si.serverAddr)
		servers = append(servers, si)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	fmt.Println("SOCKS5 listening on", *listenAddr)

	for {
		c, err := ln.Accept()
		if err != nil {
			fmt.Println("accept:", err)
			continue
		}

		//go handle(c,si)
		//fmt.Println(servers[rand.IntN(len(servers))])
		go handle(c.(*net.TCPConn), servers[rand.IntN(len(servers))])
	}
}

func parseServerURL(serverURL string) *serverInfo {
	var si serverInfo
	u, err := url.Parse(serverURL)
	if err != nil {
		panic("url parse fail")
	}
	host := u.Hostname()
	port := u.Port()
	si.serverAddr = net.JoinHostPort(host, port)
	path := u.Query().Get("path")
	enableTLS := u.Query().Get("security") == "tls"
	pcs := u.Query().Get("pcs")
	// Refuse to silently ignore a pin on a plaintext connection
	if pcs != "" && !enableTLS {
		panic("pcs requires security=tls")
	}
	if enableTLS {
		si.tlsConfig = newTLSConfig(u, pcs)
	}
	if enableTLS && port == "443" {
		port = ""
	} else if !enableTLS && port == "80" {
		port = ""
	}
	fakehost := u.Query().Get("host")
	var httphostport string
	if fakehost != "" {
		httphostport = strings.TrimSuffix(net.JoinHostPort(fakehost, port), ":")
	} else {
		httphostport = strings.TrimSuffix(net.JoinHostPort(host, port), ":")
	}
	si.httpHeader = []byte("GET " + path + " HTTP/1.1\r\nHost: " + httphostport + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	return &si
}

// newTLSConfig builds the config shared by all connections to one server.
func newTLSConfig(u *url.URL, pcs string) *tls.Config {
	serverName := u.Query().Get("sni")
	if serverName == "" {
		serverName = u.Hostname()
	}
	alpn := []string{"http/1.1"}
	if v := u.Query().Get("alpn"); v != "" {
		alpn = strings.Split(v, ",")
	}
	config := &tls.Config{
		ServerName: serverName,
		//MinVersion:                  tls.VersionTLS13,
		NextProtos:                  alpn,
		DynamicRecordSizingDisabled: true,
		// Per server: resumed sessions skip VerifyPeerCertificate, so a session
		// must never be shared with a server that has a different pin.
		ClientSessionCache: tls.NewLRUClientSessionCache(0),
	}
	if pcs != "" {
		h, err := hex.DecodeString(pcs) // sha256sum format
		if err != nil || len(h) != sha256.Size {
			panic("invalid pcs value: " + pcs)
		}
		pin := [sha256.Size]byte(h)
		// Only the leaf certificate is checked: intermediates, roots, server
		// name and expiry are ignored
		config.InsecureSkipVerify = true
		config.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			hash := sha256.Sum256(rawCerts[0])
			if hash != pin {
				return fmt.Errorf("pcs: certificate not pinned, leaf sha256=%x", hash)
			}
			return nil
		}
	}
	return config
}

func handle(c *net.TCPConn, si *serverInfo) {
	defer c.Close()

	host, port, err := socks5Handshake(c)
	if err != nil {
		return
	}

	fmt.Printf("SOCKS5 CONNECT %s:%d\n", host, port)

	remote, err := dialRemote(si)
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer remote.Close()

	// relay
	//	go io.Copy(remote, c)
	//	io.Copy(c, remote)
	// 双向转发
	errCh := make(chan error, 2)

	go func() {
		//Pack first few packets together
		b := bytes.NewBuffer(make([]byte, 0, 4096))
		b.Write(si.httpHeader)
		writeVLESSRequest(b, host, port)
		//b_debug := b.Len()
		buf := b.AvailableBuffer()
		n, err := c.Read(buf[:cap(buf)])
		if n > 0 {
			b.Write(buf[:n])
			//fmt.Printf("b_debug: %d, %d, %d\n", b_debug, n, b.Len())
			_, errW := remote.Write(b.Bytes())
			if errW != nil {
				errCh <- errW
				return
			}
		}
		if err != nil {
			errCh <- err
			return
		}

		_, err = io.Copy(remote, c)
		errCh <- err
	}()

	go func() {
		//Unwrap here but not in diaRemote() for "0-rtt"
		br := bufio.NewReader(remote)
		err := readHTTPUpgradeResponse(br)
		if err != nil {
			errCh <- err
			return
		}
		err = readVLESSResponse(br)
		if err != nil {
			errCh <- err
			return
		}
		//Safely drain bufio.Reader
		_, err = io.CopyN(c, br, int64(br.Buffered()))
		if err != nil {
			errCh <- err
			return
		}

		_, err = io.Copy(c, remote)
		errCh <- err
	}()

	err = <-errCh
	if err != nil {
		fmt.Println(err)
	}
}
func socks5Handshake(c *net.TCPConn) (string, uint16, error) {
	var buf [255]byte

	// 1. SOCKS5 authentication negotiation
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return "", 0, err
	}

	if buf[0] != 0x05 {
		return "", 0, errors.New("not SOCKS5")
	}

	n := int(buf[1])
	if _, err := io.ReadFull(c, buf[:n]); err != nil {
		return "", 0, err
	}

	// NO AUTHENTICATION REQUIRED
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return "", 0, err
	}

	// 2. Read SOCKS5 request
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return "", 0, err
	}

	if buf[0] != 0x05 {
		return "", 0, errors.New("bad SOCKS version")
	}

	if buf[1] != 0x01 {
		return "", 0, errors.New("only CONNECT supported")
	}

	var host string

	switch buf[3] {
	case 0x01: // IPv4
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:4]).String()

	case 0x03: // Domain
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return "", 0, err
		}

		n := int(buf[0])
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return "", 0, err
		}
		host = string(buf[:n])

	case 0x04: // IPv6
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:16]).String()

	default:
		return "", 0, errors.New("unknown address type")
	}

	// 3. Read port
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return "", 0, err
	}

	port := binary.BigEndian.Uint16(buf[:2])

	// 4. SOCKS5 Reply Success
	// VER REP RSV ATYP BND.ADDR BND.PORT
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", 0, err
	}

	return host, port, nil
}

func dialRemote(si *serverInfo) (net.Conn, error) {
	raw, err := net.DialTimeout("tcp", si.serverAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}

	var conn net.Conn = raw

	if si.tlsConfig != nil {
		conn = tls.Client(raw, si.tlsConfig)

		if err := conn.(*tls.Conn).Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		//fmt.Printf("DidResume: %v\n", conn.(*tls.Conn).ConnectionState().DidResume)
	}

	return conn, nil
}

func readHTTPUpgradeResponse(br *bufio.Reader) error {
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusSwitchingProtocols ||
		resp.Header.Get("Upgrade") != "websocket" ||
		!strings.EqualFold(resp.Header.Get("Connection"), "Upgrade") {
		return errors.New("HTTPUpgrade failed")
	}
	return nil
}

func readVLESSResponse(c *bufio.Reader) error {
	//VLESS Response
	//Version, Addon Length, Addon
	//expect 0,0
	buf, err := c.Peek(2)
	if err != nil {
		return err
	}
	if buf[0] != 0 {
		return errors.New("VLESS: Version != 0")
	}
	if buf[1] != 0 {
		return errors.New("VLESS: AddonLen != 0")
	}
	c.Discard(2)
	return nil
}

func writeVLESSRequest(w *bytes.Buffer, host string, port uint16) error {
	//var b []byte
	//b := make([]byte, 0, 278)
	b := w.AvailableBuffer()
	// Version 1
	// UUID 16
	// AddonLen 1, [Addon]
	// Command 1
	// Port 2
	// AddrType 1, [DomainLen], IP/Domain

	b = append(b, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00,
		0x01,
		byte(port>>8), byte(port))

	ip := net.ParseIP(host)
	if ip == nil {
		if len(host) > 255 {
			return errors.New("domain name too long")
		}
		b = append(b, 0x02)
		b = append(b, byte(len(host)))
		b = append(b, host...)
	} else if ip4 := ip.To4(); ip4 != nil {
		b = append(b, 0x01)
		b = append(b, ip4...)
	} else if ip6 := ip.To16(); ip6 != nil {
		b = append(b, 0x03)
		b = append(b, ip6...)
	}
	_, err := w.Write(b)
	return err
}
