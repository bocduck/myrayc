# Myray Client
## Usage
### Run Client
Windows - 直接运行
```
myrayc.exe -c "//example.com:443/?security=tls&path=/secret_path"
```
Windows - 在 .bat 中运行，如果你的连接是URL编码过的，百分号要双写转义。%2F -> %%2F

多服务器随机分流
```
myray.exe -c srvA -c srvB
```
### Run Chrome
```
start chrome --proxy-server="socks5://127.0.0.1:10809"
```
### Run Chrome Incognito with WebRTC disabled
```
start chrome --incognito --webrtc-ip-handling-policy=disable_non_proxied_udp --proxy-server="socks5://127.0.0.1:10809"
```
### Run curl test
```
curl -x socks5h://127.0.0.1:10809 captive.apple.com
```
## Advanced
The certificate pinning feature using SHA-256 fingerprints only applies to the leaf certificate and bypasses some basic checks.  
To trust a self-signed certificate using the standard behavior, set the SSL_CERT_FILE environment variable.
