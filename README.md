Legal Disclaimer

Export/import and/or use of cryptography software, cryptographic hooks, or technical details about cryptography may be restricted in some parts of the world.
It is your responsibility to determine the legal status of your usage or participation.

**This is AI work,use with caution**

# Go VLESS HTTPUpgrade Client

> ...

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
### Run curl test
```
curl -x socks5h://127.0.0.1:10809 captive.apple.com
```
## Advanced
Trust self signed cert by using SSL_CERT_FILE env.

Pin cert sha256sum feature not implemented.
