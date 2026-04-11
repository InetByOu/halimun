# 🌫️ Halimun (halimun-eddy)

> 🚀 Custom UDP Tunnel Engine + Multiplex + SOCKS5 Client  
> 🔐 Lightweight, Secure, and Networking Layering

---

## 🧠 Overview

**Halimun** adalah engine tunneling berbasis UDP yang dirancang untuk:

- Mengatasi pembatasan jaringan TCP
- Meningkatkan performa koneksi
- Menyediakan arsitektur fleksibel seperti VPN modern

Halimun mengimplementasikan konsep:

- 🔥 UDP Transport Layer
- 🔥 Multiplex Stream (multi koneksi dalam satu tunnel)
- 🔐 End-to-End Encryption (ChaCha20-Poly1305)
- ⚡ SOCKS5 Proxy + Traffic Redirect (client side)

---
# Port

```
iptables -t nat -A PREROUTING -p udp --dport 6000:19999 -j DNAT --to-destination 127.0.0.1:5667
```
```
ufw allow 6000:19999/udp
ufw allow 5667/udp
```
## ⚙️ Arsitektur
- Go 80%
- Yaml 10%
- Time 10%

# Project Mentah, Help!
# Otak udah nyerah
