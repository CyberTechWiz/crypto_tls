# 1-Protocol_history

**TLS** (*Transport Layer Security*) is a cryptographic protocol designed to provide secure communication over insecure infrastructure.

TLS is designed to work on top of a reliable stream network protocol such as TCP. There is also a variant of TLS called *Datagram Transport Layer Security* (DTLS), which is designed to work with potentially unreliable and lossy protocols, such as UDP.

To prevent impersonation attacks, TLS relies on another important technology called *Public Key Infrastructure* (PKI), which ensures that the traffic is sent to the correct recipient.

TLS began its life under a different name; it used to be called *Secure Sockets Layer* (**SSL**). Even though hardly anyone uses SSL today because it’s no longer considered secure, the name is still commonly used to refer to transport layer encryption. The first version of SSL came from Netscape, back when the original web browser, Netscape Navigator, ruled the Internet. The first version of the protocol never saw the light of day, but the next—version 2 — was released in November 1994. The first deployment was in Netscape Navigator 1.1, which was released in March 1995.

Developed with little to no consultation with security experts outside Netscape, SSL 2 ended up being a poor protocol with serious weaknesses. This forced Netscape to work on SSL 3, which was released in late 1995. Despite sharing the name with earlier protocol versions, SSL 3 was a brand new protocol design that established the design we know today.