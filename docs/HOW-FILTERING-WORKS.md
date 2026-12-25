# How networks restrict traffic, and how to tell which way

Opening `https://example.com` takes four steps. A network can interfere at each, and each kind
of interference leaves a different trace.

| Step | What the network can do | What you see | How `bypass diagnose` tells |
|---|---|---|---|
| 1. DNS: name to address | Answer with nothing, or a wrong address | "Server not found" | An independent resolver, asked over HTTPS, does know an address |
| 2. TCP: connect to the address | Drop or refuse the connection | Timeout | No connection at all. A server that is down looks the same |
| 3. TLS ClientHello: names the site in clear text (SNI) | Read the name and cut the connection | "Connection reset" | The *same address* answers when another name is sent |
| 4. TLS certificate | Answer in the site's place with its own certificate | Certificate warning | The issuer isn't a public authority. If the split handshake gets the real certificate, it was replaced on the way |

A sign-in page (captive portal) is case 4 for *every* site, so an unrelated site is tested too.

## Why the name is visible

TLS encrypts the page, not the first message. The ClientHello has to say which site is wanted
(Server Name Indication, RFC 6066), because one address serves many sites. A filter matches that
field and usually injects a TCP reset (RST), or answers itself.

Encrypted Client Hello (ECH) removes the name from view, but needs support from the site, the
app and DNS.

## What a split shows

TCP is a stream: the receiver puts the bytes back together however they were cut. A filter has
to do the same to see the name reliably, for every connection it watches. Many only look at the
first packet or the first TLS record.

So the same ClientHello is sent in different pieces:

| Strategy | What changes | Works against a filter that |
|---|---|---|
| `plain` | nothing | (the baseline) |
| `tcp1` | the first byte is its own segment | needs the record header in the first packet |
| `head8` | the first 8 bytes go one by one | gives up after a few tiny segments |
| `tls1` | one message in two TLS records | reassembles TCP but not TLS records |
| `bytewise` | every byte is its own segment | keeps a small buffer |

If `plain` fails and one of these works, the block is the name and nothing else, and you have
learned how far the filter reassembles. If none works, it reassembles fully.

The content is the same in every case, and the server presents its own certificate, which is
checked against the public authorities. A strategy that yields any other certificate counts as
a failure.

## What can't be concluded

- A blocked address and a server that is down look the same from one place.
- "Every handshake fails" may be the server's own doing (client certificates, old TLS, geography).
- Results hold for one network at one time. Filters change, and big sites change addresses.

`bypass diagnose` says "can't tell" in those cases.

## Try it without a filtering network

[`tests/fake_dpi.py`](../tests/fake_dpi.py) is a small first-packet name filter. The CI uses it to
block a real site for a real browser. [`tests/test_diagnose.py`](../tests/test_diagnose.py) builds
five small networks (open, name filter, interception, interception of everything, dead server)
and checks that each is recognised.
