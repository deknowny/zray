# The server: what it does not do, and what it cannot know

`zray-server` decides, `zray-server-tokio` has the sockets. They take VLESS over TCP, and over XHTTP behind a
proxy that ends TLS.

**The server does no TLS itself.** VLESS over plain TCP is not encrypted and must not be open to a network as it is.

## Known limits

- Users can reach the public addresses of the server itself, unless they are listed in `Rules::closed`. Such a
  connection stays inside the machine, and firewalls usually let that pass: a service that only the firewall closes is
  open to every user. Addresses that are not public are closed, unless `open_private` is set.
- The tests of these crates send requests written by hand. Nothing here checks the server against a real client all
  the time, neither against the one of this repository nor against others.
- With `packet-up` a target may take an upload that was cut for a whole one. The mode has no end of an upload, so a
  client whose network broke between two pieces looks like one that has said all. If that matters, use `stream-up`
  or `stream-one`. When a later piece shows that one is missing, the target gets a reset.
- With `packet-up` a client whose application only closed its connection looks the same as one that is silent: such a
  tunnel lives until the client gives it up or the limit for silence is over.
- An upload in Mux that was cut looks like a whole one if its target had already stopped speaking and more than half
  of the outside sockets of its user, or of the process, were in use. The counter `mux_hurried` tells how often a
  target did not get the 2 s in which more could have come.
- With `packet-up` the rest of an upload may be lost if the target is the first to stop speaking. The server takes
  pieces until none has come for 2 s, or for `after_target` if that is shorter. Later ones are refused, and the
  target does not notice. A piece counts from the moment its head is here, so on a slow line one that needs longer
  than that to reach the server is late. If more than half of the places or of the outside sockets, of the user or
  of all, are in use, the server does not wait at all. What comes later is lost then, and the target may take an
  upload that was cut for a whole one: it gets a usual end. Whoever runs the server sets these limits, there are no
  usual ones: with fewer than twice as many as a user has open at a time some uploads lose their end like this. The
  counter `http_hurried` tells how often the server did not wait.
- When an XHTTP client has gone, nobody hears its target any more. If it still speaks, it has to take something of
  the upload every `last_bytes`. Once it was sent all, it may say 64 KiB more, within the same time. Then the
  connection is closed, and what the target has not read by then may be lost, as with any client that closes while the
  other side still speaks.
- While the server connects to a target, it does not notice that a client over plain TCP has left. The place and
  the socket stay taken until the target answers or `dial_within` is over.

## XHTTP

- The proxy in front speaks HTTP/1.1 to the server. TLS, HTTP/2 and HTTP/3 are its affair.
- Session and number go in the path, data in the body, padding in `Referer`. There are no settings for the other
  places that `extra` knows.
- Every request that is not served gets the same 404, whatever was wrong with it.
- Behind a proxy an answer can be told from the proxy's own by the headers that the proxy itself adds or leaves
  out. That is set up in the proxy.
- With `is_behind_proxy` the last address in `X-Forwarded-For` counts as the client's. If it is not a bare address,
  for example with a port, the address of the proxy counts, and then all who come that way share one limit.
- Every request that waits for others has a connection of its own from the proxy. Their number is limited
  (`early`), and with no place left the tunnel breaks. A tunnel whose first piece is not the first to come takes
  one of the places for those who have not shown a user yet.
- If all places for connections are taken, a new tunnel is refused and does not wait.

### How a tunnel ends

- If the way down is closed while a piece is missing, the tunnel breaks, and the target gets a reset. So it does when
  a request was cut in the middle. If nothing is missing, a slow target still gets all that came, and then the end,
  unless it speaks for too long, see Known limits.
- If the way down never came, the target's connection may stay open for up to 30 s after its end.
- A tunnel has its place among those of its user until the request for the way down is done or gives up, also when the
  target has left long before.
- An answer that broke has no last chunk. Caddy 2.11.9 passes that on; 2.6.2 made it look like a whole answer.

### What a tunnel costs

Processor time, next to a program that only passes the bytes on, both on the same machine of GitHub (Linux), without
the proxy in front. Lowest and highest of four runs on three machines; two runs on one machine differ much less than
runs on two:

- 100 tunnels at once: 0.97 to 1.16 on the way up, 0.87 to 1.03 on the way down.
- One tunnel that uploads as fast as it can: 1.10 to 1.22 for `stream-up`, 1.12 to 1.43 for `packet-up`; for one that
  downloads 1.00 to 1.06 and 1.07 to 1.19.
- Short tunnels, 20 at a time: a quarter to two fifths more (1.24 to 1.43).
- Round trips of one byte: 1.19 to 1.36 for `packet-up`, 1.18 to 1.31 for `stream-up`.
- Uploads in bits, with stops of 12 ms, 50 tunnels: 1.14 to 1.26 for `packet-up`, 0.66 to 0.87 for `stream-up`.

What goes to the target is written without joining it first, except little chunks. One case got slower by that: a
single `stream-up` tunnel behind Caddy, all on one machine, that uploads as fast as it can. It takes about a quarter
longer (1.19 to 1.30 times the time: 9.7 Gbit/s instead of 12), with about 5 % less processor time. Why is not known.
At 1 and at 2.5 Gbit/s the same tunnel takes as long as before, with 27 to 28 % less processor time; between 2.5
Gbit/s and full speed it was not measured.

## Who may still speak

- A client that has properly said all and still listens gets whatever the target says, for as long as the target
  says it: a large download looks like that. There is no limit for the whole, only for silence, and bytes that the
  client does not take are silence too. If the client is gone, the connection ends with the first write that fails.
- In Mux a session has a number of 16 bits, chosen by the client, and it means something only inside its own
  connection: nobody reaches the sessions of another connection with it. What happens when a client opens a session
  with a number in use, the protocol does not say. Here the new session takes the number, and the old one is over.
- A connection of Mux that ends without a word about a session has cut it, and the target gets a reset. Its answer
  ends there too: about a second after the target took the last bytes the session is over and has failed, also for a
  client that still listens. Whoever wants the answer says that the session has ended. The end of a plain VLESS
  connection over TCP is a proper end: it has no other.
- When the target of a Mux session is done, the client is told, and the session is over for it. It may have sent more
  before it heard of that, so the target's socket stays for up to 2 s. If more comes, or the connection of the client
  breaks, the target gets a reset. If the client ends the session or the connection properly, or says nothing, the
  target gets a usual end. If the stream stands still because of another session, nobody knows what is in it, and
  after the 2 s the target gets a reset. Bytes that come later are lost without a word. Such a socket counts among
  those of its user, and stays only while at least half of them, and of all in the process, are free.
  The 2 s are provisional: what other clients say after the end of a session has not been measured yet.
- When the target of a `packet-up` tunnel is the first to stop speaking, the client gets the end of the answer at
  once, and pieces may still come. The tunnel keeps its place and its socket until the client has been silent for
  2 s, while no piece is on its way here and the target has taken all that came. Then the target gets a usual end,
  or a reset if a piece in the middle is missing. A client that goes on sending, however little, keeps the place for
  as long as it does. Like any other connection that is not silent, it counts among those of its user, and there is
  no other limit. A piece that stands still in the middle is silence too, with `after_target` as its limit, and the
  target gets a reset. If writing to the target fails, all is over at once.
  The 2 s are provisional here too. By its code the client of this repository sends nothing new after the end of the
  answer, so they suit it, but that was not measured. Nor was what other clients send then, and how late.
- The name of an XHTTP session comes from the client and is the only thing that ties its requests together, so it
  has to be long and random. A second way down or a second stream for the same name is refused, and the tunnel that
  is there goes on. The server writes no log, so names, users and targets do not get into one.

## Memory

The limit counts bytes that wait in the process. It does not count what the kernel holds for sockets, nor the
process itself.

What the kernel holds may outlive its connection, and then none of the limits here sees it. A side that was sent
everything still gets the rest after the connection is closed. If it does not take it, Linux 7.0 kept the rest for
nearly 2 minutes when the other side had vanished, and for nearly 6 when it was there and did not read (measured once,
with the settings Linux comes with).

An XHTTP tunnel whose client asks for much and does not read holds about 300 KiB. Once the limit is reached, it is
at most three pieces of 16 KiB for each tunnel that comes on top.
