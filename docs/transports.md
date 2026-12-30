# Transports on the wire

What captures and official builds (Xray 26.11.9, sing-box, shoes 0.3.8) showed beyond the RFCs and the
public settings pages, and what this client does about it.

## XHTTP

- `/` is added to the end of the path only when the session or the sequence number goes in the path.
- `xPaddingObfsMode` turns on the other padding settings; without it padding goes in `Referer`.
- `tokenish` padding is random letters and digits; its length is counted in HPACK's Huffman code.
- Data in headers and cookies is base64url without `=`, in numbered pieces: `Name-0` and `name_0`.
  Without `uplinkChunkSize` a piece has 3000 to 4000 characters in a header and 2000 to 3000 in a
  cookie, and never fewer than 64.
- Names of tables in `sessionIDTable`: `Base62`, `Alphabet`, `ALPHABET`, `alphabet`, `BASE36`,
  `base36`, `HEX`, `hex`, `number`. Any other text is a table itself: two or more of `A-Z a-z 0-9 - _ . ~`.
  With a table goes `sessionIDLength`, from 8 to 1024.
- Links also have `sessionPlacement` and `sessionKey`. Here they mean `sessionIDPlacement` and
  `sessionIDKey`.

- `mode=auto` is `packet-up` over TLS and `stream-one` over REALITY: a server behind a CDN that let
  only `packet-up` through answered Xray 26.11.9 with `auto` and nobody with `stream-up`.
- Xray offers `h2` and `http/1.1` for gRPC whatever `alpn` the link has; links with
  `alpn=http/1.1` and gRPC exist and work.

Refused by name: XHTTP over HTTP/1.1 (without TLS, or when the server chooses it), `downloadSettings`, and
any word or value of `extra` this client does not know.

- XHTTP over TLS: Xray offers `h2` and `http/1.1` and then speaks HTTP/1.1 only if the link says exactly
  `alpn=http/1.1`. This client offers both, whatever the link says except exactly
  `alpn=h3`, which means HTTP/3, and works only if the server chooses `h2`.

With `packet-up` the target gets a `POST` only when all of it is there. If the target has ended its side without
a word and reads on, some servers end the tunnel after a second without a whole one. So on a line that needs
longer for one, a loss included, such an upload is cut, and the application gets an error. At 1 MB/s
that was about 1 in 80 over HTTP/3, on slower lines it is more. `stream-up` and
`stream-one` have no such pauses.

A known limit: three things have to come together. The target has ended its side, the upload still goes on, and its
share of the line is below about 350 KB/s, so a full `POST` of 352 KiB takes longer than that second. This is reckoned
from the size, not measured. An application that writes less than its line carries sends smaller `POST`s and does not
meet it. Requests as large as the line carries in half a second would avoid it, but everybody on a slow line would pay:
with 12 uploads at 1 MB/s about 24 requests a second instead of 3, and a new connection twice a minute instead of every
four minutes. So the size does not follow the speed. That is to be looked at again if such an upload is cut for people
and not only in a test: first how often it happens and at what speed, then smaller requests only for an upload whose
target has already ended its side.

A known limit: over HTTP/3 most such uploads are cut when a fast line suddenly gets slow. In a test the line fell
to 700 KB/s after 20 MB and held a queue of 2 s, 1.4 MB. 9 of 176 uploads arrived whole in four runs, and 20 of 20 in
a fifth on another machine. Where the queue was measured, all that were cut had filled it: more was on its way than
the slow line could hold, up to 4 826 datagrams were lost, and the next `POST` came too late. Those that arrived had
at most 1.35 MB waiting and lost nothing after the change. Wherever the test could tell, the application got an error.
Over HTTP/2 every upload arrived.

When the server ends the download, the session is over and takes no more `POST`s. The application reads the whole
answer. If some of its own data had not left by then, or the server refuses the last `POST`s or does not answer them
within 2 s, that is an error: see [a cut upload](#a-cut-upload). So `shutdown` may take 2 s longer than the answer. An
application that ends first waits in `shutdown` until all of its data has left and the server says that it took it, but
no longer than 2 s without any of the data moving: the target may take no more until somebody reads its answer. As long
as the data goes out, the wait goes on. After that time nothing is thrown away: the rest is sent while the application
reads. What turns out to be lost is an error for the reader, in place of the ordinary end and after the whole answer;
that end may come up to 2 s later, only then. The local proxy hands on the whole answer and drops the rest of the
upload without a word. An application that drops the stream without `flush` or `shutdown` hears of no loss, as with
TCP. What it sent before `shutdown` still leaves after it has dropped the stream: the request is given up when the
target answers, but not sooner than 2 s after the end, or after 10 s in which none of it moves, and after 30 s whatever
moves. If the application had sent nothing for 2 s and its upload does not move later than 1 s after it has gone, that
is a cancelled download: the request is given up once 256 KiB more of the answer have been thrown away. A target that
reads slowly has that long, and not 2 s, to take from the server what is left of the upload, and nobody hears of the
loss. A line that takes nothing while some of the upload waits for it counts as moving, also if it travels in headers.
What others send there does not, except over HTTP/2 while it fills the queue of 64 KiB for the line and the server's
windows would let more of the upload out. Over HTTP/2 a closed window of the server does not count: after 10 s the rest
is lost. That is so, too, if it is the connection's window and others have filled it. Over HTTP/3 a closed window holds
the stream, too, for those 30 s at most, and only a request that the server gave no stream is given up after 10 s. The
time begins again when the line has taken the last of it. Over HTTP/3 what the server's QUIC has not confirmed counts
as moving, too: QUIC takes much more than has left, and giving the request up would overtake it. When a connection
fails to open and no other takes requests, one that has told its end is given up for each stream that waited for just
that connection, if that makes a place where the stream can go at once. An upload may not need the place in the end, if
its own connection takes a little more. No place is made on a connection that has been silent for more than 1 s or
whose server has lowered its limit, and over HTTP/3 hardly ever: there only the server gives a place back. At most 256
such streams of a transport stay, and with at most 8 MiB that have not left. With more streams, those that have told
their end go first, and over HTTP/3 those of them whose data has arrived; with more bytes, the oldest that still has
some, and what it has is lost: the server gets a reset, not an end, and QUIC drops the rest of that stream, too. One
that has told its end is not reset over HTTP/3: what QUIC has taken still goes out, but the server may drop it, for the
request is given up before. That is up to 4 MiB for a connection and is not counted here. All this holds for Trojan
and Shadowsocks, too. To an application that goes on reading they tell the end only after 2 s of silence, sometimes 4 s;
when it drops the stream after its `shutdown`, at once. So a stream may stay for those 10 to 30 s after its application
if the server takes nothing. What is lost then is lost without a word to the application: `shutdown` had succeeded, and
it is gone.

VLESS with encryption can send nothing of the application's before the server has answered its handshake, nor before the
last piece of its own padding, which may be told to wait. If the application has written, ended and gone by then, the
stream goes on without it until everything is with the transport, for 10 s at most; the times above begin after that. If
the server does not answer by then, or a longer padding is not over, the data is lost and the server gets a reset, not an
end. Nobody hears of it. At most 64 such streams of a server go on, with up to 128 KiB each. What the next ones have is
lost at once.

Twice a whole answer over XHTTP with REALITY came without its end, and the stream hung. In 10 000 cut uploads on
24.12.2026 that did not come back, and what the reason was is not known.

A server that refuses a `POST` in the middle of the download has often lost the target, and over several connections
that word may come before the end of the answer. The reader gets what still comes, and the writer its error after
that. If nothing comes for 2 s, the reader gets the refusal as an error. It is the same if the server has not begun to
answer yet, and if a connection breaks that carried only `POST`s. If a request is tried again over a second
connection and both tries lose the upload, the writer may hear of it only when the second one ends: 2 s after the last
that came over it.

That the server took a `POST` does not mean that the target got it: some servers answer as soon as they have it, and
keep up to some twenty megabytes that wait for the target. If the target leaves then, everything has been answered,
and nothing tells the client of the loss: of uploads of 20 MB that a target cut, about 1 in 12 looked whole, and of
uploads of 2 MB all did. With plain TCP it is the same for what the system still holds.

With `stream-up`, `stream-one`, `http` and gRPC the upload is the body of one request, and a server that wants no more
of it says so after its answer (`RST_STREAM`, over HTTP/3 `STOP_SENDING`). If some of the data had not left by then,
that is the same error in the same places, and the answer is whole. `shutdown` waits for the data to leave, no longer
than 2 s for the last of it, or 2 s without any of it moving, as with `packet-up`. Then it returns without an error,
because the rest may still arrive. If the server does not take it, the reader gets the error, after the whole answer
and in place of the ordinary end. If some of the data is still here, that end waits up to 2 s for the server's word and
then for as long as the data moves, up to 2 s without: 4 s if nothing does. Over HTTP/2 it is longer while the server
has not confirmed what fills its window, see below. `shutdown` does not wait longer for that.
When it returns so, the rest and the end no longer need the application: they are with the connection's side, about 320
KiB for a stream at most, and leave as described above also if the stream is dropped at once. A server that takes no
more of it loses it in the times given there. VLESS with `encryption` keeps the upload back until its handshake is
over and its padding has left. `shutdown` may succeed before that, and a stream dropped then goes on for up to 10 s
more, as described above. An application that does not read to the end after `shutdown`
does not hear of the loss. If it has read the end before, only `shutdown` is left to tell: it waits until the reader
would have known, 2 to 4 s if nothing moves (over HTTP/2 longer, as above), and returns the error itself. If all of it
had left, nobody tells how much the target read, and the upload looks like a whole one. WebSocket and HTTPUpgrade have
no such word from the server at all. But nothing may follow a WebSocket's
`Close` (RFC 6455, 5.5.1), so a write after the server's is an error, once the reader has the whole answer. That is
also so for a goodbye of TLS; `shutdown` without such a write succeeds. What was written before and was not in a frame
yet when the `Close` came is lost, and the error is the same. Frames that were ready still go out, and nobody tells
whether the server reads them. Only over VMess, if the application had ended and no more than 81 bytes waited, nobody
hears of it: that may be VMess's own last chunk, and whose bytes they are cannot be told there. Vision's last block may
be longer, so there the end may rarely be an error although nothing of the application's is lost: when the `Close`
comes while that block waits. A write notices a `Close` that has come if the end of the answer was read before or
somebody is reading. Otherwise, and while the `Close` is still on its way, a write and `shutdown` succeed, and that
loss nobody hears of.

The error after an answer means that the server did not take the rest within 2 s, not that the rest is gone for good: it
still goes out if the server lets it in later and the application has not left. Over HTTP/2 no time runs while the rest
waits for the line, behind other streams or on a slow network, as long as the line takes something. If it has taken not
a byte for 85 s, the rest counts as lost and the error comes 2 s later, even if the server still sends to others.
If the server's window is closed, it may only not have
seen yet what filled it, so the client sends a `PING` behind that, and the 2 s begin with the answer. If the server
falls silent, an application that ends its upload may wait up to 90 s for the error. Nothing waits like that for one
that has left. The number of such questions is limited. gRPC servers hang up on a client with too many `PING`s, and
other servers get no more than three in one silence. When no more may be sent, the application waits just as long as for
a silent server. So over gRPC a real loss may be told only 85 to 90 s after the answer. That happens if a request has
used up the `PING` before and the server does not reset the stream. A server that has never answered such a question
gets no other. Then the 2 s run at once, and on a slow line the error may be a false one. Whatever other streams send
and ask, all this takes no more than 90 s from the end of the answer, or from the upload's own last data if some of it
still went out later. Over HTTP/3 a rest in a frame that QUIC has taken only a part of is still lost without a word if
the server ends the answer and takes no more.

If the connection breaks after a whole answer, an upload counts as cut only if some of it had not left. Over HTTP/3
that is what QUIC had not taken, over HTTP/2 what still waited in the connection's queue or had left it for TLS and
had yet to go on to the system, but for one TLS record that a `fragment` mask (`fm`) still cuts up. What the system
had taken is lost without a word, so a `stream-up`, `stream-one`, `http` or gRPC upload over HTTP/2 may look whole
after such a break. Over HTTP/3 it may, too: after the break nothing tells whether the server got what QUIC had taken,
the end included, and nobody hears of that loss. An upload looks whole as well if the application wrote a little more,
up to 16 KiB, between the answer and the break: that passes for a goodbye. With `packet-up` it does not: a `POST`
without an answer is a loss, whichever the version of HTTP, and so is one that was answered before all of it had left.
Known limit: a server that ends the tunnel together with the target may reset a `POST` that it has already passed on.
The answer is whole then, and the application gets an error for an upload that arrived. Nothing tells that from a real
loss, so the error stays.

### A cut upload

Many applications stop reading at the first error of either half, so the writer's error does not come before the answer.
This holds for every protocol, whether the server took only a part of the upload or the connection broke. Hysteria and
TUIC tell only of a connection that broke and of a stream that failed: what a server throws away after an answer while
the connection lives, nobody hears of (see `docs/compat.md`). While some of the answer waits to be read, or more of it
may come, a write and `shutdown` wait, and nothing is taken; they return the error once the reader has the end, or 30 s
after its last read or after the loss, whichever came later. If there is nothing to read, the error comes at once, or
within 1 s if only writes fail and reading does not: an answer may still be on its way. If the reader took data and has
not come back, it may still be passing it on, and the error waits up to 2 s for it, the reader's own error too.
`read_to_end` and `read_exact` look like that even while they wait. So an application that writes everything and reads
only then may wait 30 s if the answer is there early; it can still read the answer after the error.

Those 30 s are for a loss that is known and an answer that waits to be read. Over Hysteria 1 and 2 `shutdown` may
wait for another reason: the server has ended without a byte of an answer, the application has not ended before that,
and QUIC has yet to take a part of the upload. Whether that part is lost is not known then. `shutdown` succeeds as soon
as QUIC has taken all, returns the error as soon as something is lost, and gives up with `proxy: timeout` 300 s after
the last byte that left, or after its own beginning if that came later. The 30 s do not come on top: there is no
answer to read. See `docs/compat.md`.

`flush` does not wait until the answer is read. While there is something to read it succeeds, and the loss is an error
for the next write, for `shutdown`, or for the reader in place of the ordinary end. Otherwise the reader gets an
ordinary end after the whole answer, unless `shutdown` had succeeded before the loss was known or the connection broke.
Once the end has been read, `flush` returns the error, up to 2 s later as above. Over Hysteria and TUIC it always
succeeds, and only a write or `shutdown` tells of the loss, or the reader if `shutdown` had succeeded before.

Where the protocol tells that the server had taken everything when it ended (AnyTLS, HTTP/2, gRPC and XHTTP), up to
16 KiB written after that, before the end was read, is no loss: TLS says goodbye that way. The same holds over
Hysteria and TUIC after the whole answer when the connection has ended. Nobody gets it, and all calls succeed. If an
HTTP connection breaks before the end of the answer has come through, nobody tells what had arrived until then, and a
goodbye after that is a loss. Right over TCP or TLS and over WebSocket nobody tells, and a goodbye to a connection
that is gone is an error like any other. Once the end has been read, a write fails, though the first one may still
succeed where the server's end does not say whether it reads on.

### Over HTTP/3

XHTTP goes over QUIC if the link says exactly `alpn=h3`, as from Xray 26.11.9; `mode=auto` is `packet-up` then.

- The ClientHello is Chrome's whatever `fp` the link has, and an unknown `fp` is refused. Xray sent one like
  Chrome's too without `fp`, with `chrome` and with `firefox`. We have no capture of another browser over QUIC.
- Connections are shared, doubted and replaced as over HTTP/2, with these differences. A connection in use
  is asked every 10 s, because QUIC ends one after 30 s of silence. It is not given up sooner either, whatever `Limits::silence`
  says, while no other connection hears the server; new requests go to another connection long before.
  When another connection shows that the network was away, a silent one gets no more time than that. A
  new one that UDP does not answer is given up after 5 s, not 8, and tried once more like one over TCP.
- No more waits in QUIC's own queue than the network takes soon: a quarter of the congestion window, at least
  64 KB. Streams take turns there, so with a long queue all `POST`s of `packet-up` arrived at the same time, at
  the end. 2 MB at 1 MB/s brought the target nothing for 1.8 s, now for 0.6 s, and for 0.8 s where a full
  queue loses packets. Over TCP it is 0.5 s. 100 MB to a real server on the same machine took 6.0 s before and
  after, with 50 ms on the way 6.2 and 6.3 s. In the simulator with 5 % loss and 600 ms there and back uploads
  take 3 % longer.
- There is no second connection for uploads: that rule is about the window of an HTTP/2 connection.
- When the network goes away in the middle of an upload, a server that owes an acknowledgement is reminded once,
  about 8 s after its last word. QUIC's own probes come ever more rarely and may miss a server that gives a client up
  after 10 s. What is under way waits for twice the idle timeout of the server, at most 30 s: it may have heard us
  and still wait for a probe of its own. New requests go to another connection once that timeout is over. After a
  restart of such a server an old upload learns of it that much later. All but the one reminder goes for Hysteria 1
  and 2 and TUIC, too.
- **An upload over HTTP/3 may still break off in such a pause**, because that one reminder gets lost with the
  network, too. In the simulator with Cubic, of 80 uploads each: with a server that waits 10 s 7 broke in a pause of
  8 s, 26 in one of 9 s and all in one of 15 s; with one that waits 30 s none in 15 s, 14 in 20 s and 46 in 24 s. The
  server is reminded once, on purpose.
- Hysteria 1 and 2 and TUIC choose the other way: while something is unacknowledged and the server is silent, no more
  than about 2 s pass without a packet of ours. Where QUIC's own probe is further away than that, reminders fill the
  time up to it in about equal parts, one packet each, at least 1.3 s apart. The probe itself still leaves at the moment
  at which it would have left without them. The first reminder waits for 2 s of silence and for two round trips. There
  are at most 20 in one silence, and none once the server's idle timeout is over or after 30 s: that is for idle timeouts
  up to 30 s, with a longer one QUIC's own probes after that time come later than without reminders. RFC 9002 wants the
  time between probes to double; one packet in a second or two presses on no network. Without anything on its way nothing
  is sent.
  **The limits,** in the simulator, of 80 uploads each that the server echoes, without the reminders in brackets:
  - one probe of QUIC may leave at another moment than without reminders, because quinn shows its nearest timer only:
    less than half a second off in a pause that begins before the server has confirmed the handshake, and less than 2 s
    on a way of 4 s there and back, where a keep-alive comes first;
  - a pause of 9 s leaves a server that waits 10 s one second to hear us, and not always does a packet fall into it: 5
    broke with Cubic (26), 4 with NewReno (10), 20 with BBR (73), 29 at a fixed 0.8 MB/s (80). In a pause of 8 s none
    did, whatever the congestion control;
  - a server made with quinn whose window is full of what it sends us holds back even its acknowledgement until its own
    next probe. With one that waits 30 s and pauses of 20, 24 and 27 s 6, 20 and 23 broke with Cubic (14, 46, 64), 1, 10
    and 11 with NewReno (18, 56, 68), none with BBR (2, 18, 46). It is we who end those connections, after our own 30 s.
- An upload in one request ends with an empty DATA frame: some servers lose a body when the end of the stream
  comes together with it, as when an application sends a few bytes and closes.
- A server sees more than the network does, so HTTP/3 itself is Chrome's too: the settings with a reserved one, a
  reserved frame, `PRIORITY_UPDATE` before each request, the numbers of the streams and how the QPACK table is
  filled. The sources are the QUIC Interop Runner's recordings of Chrome 144 against eight servers (23.12.2026)
  and our own of Chrome 159; `crates/http3/tests/chrome.txt` is one of ours, and our encoder repeats it byte for byte.
  The table is used only if the server's settings allow one. The settings leave in a packet of their own, as in
  all eight recordings; the first request follows in the next one without waiting for the server.

## Decisions

- A stream counts as open when the request has left, not when the response has come: some servers
  answer only after the first bytes of the body.
- A connection the server closed before the first request is the server's answer: no second try.
- WebSocket, HTTPUpgrade and XHTTP's `packet-up` do not pass on the end of the application's data.
  WebSocket has no half-close, and Xray behind HTTPUpgrade answers one by breaking the connection,
  with the response that was already on its way.
- gRPC tells the end of the application's data after the answer has been quiet for 2 s, or when the call is over.
  HTTP/2 can say it at once, but sing-box 1.8.8 then drops the rest of the answer.
- That quiet, for gRPC as for Shadowsocks and Trojan, begins when the application has taken the last of the answer
  that had arrived: while it does not read, neither does zray, and more may lie in the socket. So a server hears
  of the end up to 2 s after an application that reads slowly has caught up.
- A gRPC message that would fill a frame goes in two when the server's window ends inside it: what still fits goes at
  once, the rest when the server gives more. That is on purpose. Chrome cuts its data frames by the windows of the stream
  and of the connection in the same way (`SpdySession::CreateDataBuffer` in Chromium), and waiting for room for a whole
  frame would leave a part of the window unused.
- A connection gives its read buffers back after one or two seconds without data. One whose application has
  stopped reading keeps them until it reads again: up to 64 KiB for TLS records, perhaps 128 KiB with a record half
  arrived, beside the unread answer itself.
- All queues of an upload above a connection of its own hold 64 KiB together, as they do above a shared HTTP/2
  connection.
- HTTPUpgrade asks without `Sec-WebSocket-Key` first: sing-box refuses a request that has it. A web server
  in front may refuse one that has not. After status 400 or 426 the opening asks once more with the key,
  on a new connection and within its budget, and the next connections send the key for 10 minutes.
  A failed request with the key ends that at once. The limit is for a server that takes the key for a real
  WebSocket: it answers 101, so nothing fails in the transport.
- WebSocket offers `permessage-deflate`, as Chrome does, and reads compressed messages if the server agrees. A message
  may grow to 16 MiB. Our frames then are marked as compressed too, because Chrome compresses all of its own, but
  they hold stored blocks: the content is encrypted already, and Chrome's frames with such content have the same size.
  Frames whose content could be compressed are therefore larger than Chrome's.
- A server that cannot do it gets another chance: after status 400 or 426 the opening asks once more without the offer,
  within its budget. After these, a connection closed without an answer, a wrong agreement or data that cannot be read
  the next connections do not offer it for 10 minutes. If a request without the offer fails too, that ends at once.
  With early data (`ed`) the first bytes are gone with the refused request, and nothing is sent again: the application
  gets the status as the error of that connection.
- One request carries at most 3 KiB of data in headers, which fits in a server's usual 8 KiB limit.
- A `POST` of `packet-up` carries about 352 KiB at most, also where the link allows more: a server hands one on only
  when all of it is there, and with 1 MB in each, 5 of 12 uploads broke off when the line fell to 700 KB/s, with 512
  KiB none. What waits for the next one and what is left of the one on its way out are together no more than that
  either, and all queues between one application and a shared HTTP/2 connection hold 64 KiB together. The last piece
  may overshoot by up to 32 KiB, so an upload in full requests holds 448 KiB at most. Copies of requests of up to 200
  KiB, kept for a server that refuses them, come on top, 200 KiB together: 648 KiB (664 KB) at worst. A second try of
  a silent opening adds nothing to that: it begins only while the first piece, of up to 16 KiB, is all that the
  application has written, and until one of the two has an answer the rest waits in the 64 KiB in front of them. These
  sums count bytes of data that comes in large pieces, for each small write has a buffer of its own, and leave out
  what the connection itself holds. They are not for HTTP/3, where every queue counts alone and QUIC keeps what is
  not confirmed, nor for UDP inside a stream. Room is given back 64 KiB at a time, because each time wakes the
  application. Smaller requests are more requests, so a connection has carried its share after fewer bytes. While two
  that have done so still owe answers, the newest takes a few requests beyond its share, so that no fourth connection
  opens. One still does if the newest falls silent while the one before it owes answers. The usual pause of 30 ms
  between two `POST`s is meant for one as large as the link allows. After a `POST` of 128 KiB or more, where the link
  allows more, it is shorter in proportion: with 1 MB allowed about 4 ms after 128 KiB and 11 ms after 352 KiB, so for
  each byte it is never shorter than after 1 MB. An application that shares the processor with others does not always
  fill a request in time. But each request costs a part of its connection, so after such a `POST` one that could still
  grow, by 64 KiB or more, goes 20 ms after it at the soonest. The end of an upload does not wait for that. Smaller
  requests have the whole pause. A link that sets another pause keeps it as it is; 30 ms in a link mean the same as
  nothing, because many spell out the defaults.
- A long upload in `packet-up`, over HTTP/2 and HTTP/3, replaces a connection that has carried its share of requests at
  any time, not only while the opening still has time and handshakes. Each replacement is one handshake of its own with
  10 s of time, and uploads on the same connection share it. Until it is open they go on over the old one: after 980
  requests one `POST` at a time, the uploads by turns, because nginx takes 1000 and drops those that are on their way
  then. If it fails, all together try again after 2 s, then every 60 s, and the pause between two `POST`s is the usual
  one. When the server takes no more over the old one, an upload waits up to 90 s for the new one, and then the
  application gets the error.
  An upload that has had nothing to send and every answer for 2 s gives back the connections that have carried their
  share, except the only one that still works. So its next `POST` may have to wait for a handshake.
- Over HTTP/2 a `POST` of `packet-up` goes out a second time only if the server has said that it did nothing with the
  first (RFC 9113, 8.7): its stream is above the last one that `GOAWAY` names, or was reset with `REFUSED_STREAM`, and no
  part of an answer has come. It keeps its number and goes before anything new. In any doubt, when the connection
  breaks without `GOAWAY` or the stream is reset for another reason, the server may have taken it: it is not repeated,
  and the application gets the error. So it does when the same `POST` is refused twice. For this up to 200 KiB of an
  upload are kept until they are answered, the newest, because those are what a server refuses. Nothing waits for
  that: when the copy of a `POST` had to make room, or it is larger than all of it, its refusal is an error.
  So an upload still breaks off, with an error, when more than 200 KiB of it are on their way as the server's
  `GOAWAY` comes: with 300 ms there and back from about 0.7 MB/s on, with 100 ms from about 2 MB/s on.
- So that this stays rare, a `GOAWAY` without an error in the middle of the work tells how many requests the server
  takes over one connection. Then the next one is opened 32 requests before that, and an upload goes on over the old
  one up to the limit. Fewer than 64 are not taken for a limit. After three such connections one carries all
  that the server is known to take and then, beyond that, only `POST`s that can go out again: if they are answered,
  the limit is forgotten; if the server ends the connection at the same number, the next one that finds out comes
  after twice as many, 63 at most. A server that has begun to take fewer costs once more what was on its way then.
  The limit is forgotten when the server has not shown it for an hour, and with the end of the program. It holds for
  all transports over HTTP/2.
- A TUIC stream that the application gives up is reset only when the server must have read its command: after three
  round trips and 1 s in which the server was heard all the time, counted from when the command had left. QUIC tells
  that only roughly: nothing waited to leave any more, or every stream had had four turns. If the reset came first,
  a server might take the stream for a mistake and close the connection with all the others. In a silence of the
  network the time begins anew.
  Until then such a stream goes on sending what QUIC had taken already. That takes a part of the line, and an upload
  beside it is slower for as long. It also holds one of the streams the server allows: after many at once a new request
  may wait for as long. The server also opens a connection to a target nobody
  needs any more, and closes it with the reset.
- TUIC has no word for a wrong password: the server closes the connection, and may end the stream just before. So
  as long as a server has answered nothing on a connection, the end of a stream without an answer is told only after
  250 ms, or as soon as the connection ends, and then as a refusal. A server that needs longer to close looks like one
  that could not reach the target. The price: a target nobody listens at is told 250 ms later if it was the first
  request on a connection.
- Over Hysteria 1, Hysteria 2 and TUIC a new stream does not wait for a long upload on the same connection. All streams
  share one limit on what the server has not confirmed yet, 4 MiB, and 128 KiB above it are only
  for streams that have written little lately. HTTP/3 keeps no such room. It does not help where the server itself
  takes less on the whole connection than the network holds: a new stream waits there as before.
- Over Hysteria 1, Hysteria 2 and TUIC an answer that the application does not read takes no room from the others. For
  each one that it has not kept up with for a second, the server may send 6 MiB more, until that answer has been read
  to the end or given up. In all it may send 30 MiB that nobody has read, 15 MiB without such answers. So beside three
  of them 12 MiB are free, and five stop all others on the connection until something is read. All of it lies in
  memory. What QUIC has allowed it cannot take back: the extra room stays until as much has been read, and until then
  it counts in the 30 MiB. What has come of an answer that is given up counts as read. What was still on its way then
  does not, and a short answer never fills its 6 MiB: after many of those, one after another, less than 12 MiB are
  free beside three unread answers, or nothing, as without the extra room. An answer that is read brings it back.

## Several uploads at once (HTTP/2)

Xray 26.11.9 as an XHTTP server lets 1 MiB be on its way over one connection, all streams together. So one
connection sends at most 1 MiB per round trip: about 140 Mbit/s with 60 ms, 84 with 100 ms, 42 with 200 ms.
Only a line faster than that notices. Downloads gain nothing from more connections, and one file goes over one
connection in any case. A link that wants more connections says so in `xmux`; then nothing below applies.

Without `xmux` XHTTP opens a second connection, never a third, when the window and not the line is the limit: the
window was used up, and the server took 95 % of it in at most 1.15 of the connection's shortest round trip. It opens
in the background, and nobody waits for it. What runs stays where it is, so the next requests gain. From then on,
until the network changes, it also opens when a fifth request joins four on the only connection.

- Answers an application does not read stay in memory and hold their part of the connection's window, 6 MiB each at
  most of 15. The others live on the rest. The memory behind them is [hardly more](#one-limit-for-answers-that-nobody-reads).
  With more than 9 MiB unread the
  next request opens a second connection in the background, on the terms below, and does not wait for it:
  beside two such answers a small one still gets through. Later ones go to the new connection. A third such answer
  stops all others on its connection, the request that opened the second one too, until something is read. Over HTTP/3 it is the same, but
  QUIC does not say how much waits there: two answers count that an application has not kept up with for a second.
- An answer that the application keeps and does not read holds its memory, until all such answers together reach
  [their limit](#one-limit-for-answers-that-nobody-reads). One that is dropped holds none.
- New requests go where fewer are busy. A `packet-up` tunnel that has sent everything and got nothing for 0.5 s does
  not count there: the server cannot be told of its end, so it keeps its place for 7 s after the answer. One that
  still downloads counts.
- Only if the last handshake is a minute old. A network that falls silent takes both connections with it, and the
  handshake after that should be the second within a minute, not the third.
- Not for 10 minutes after a refused or silent connection. A refused second one does the first no harm.
- Unused for 60 s it is closed, but one that unread answers brought only after 300 s, like any other: the next request
  may come later than in a minute, and would open one more. If uploads needed it on this network, `revive()` brings it
  back when the server answers at once and the last handshake is a minute old, so that an application that wakes up
  does not wait for it during its first uploads. At once is within 0.3 to 3 s, by the round trip: later the connection
  counts as silent, and there is no second one for 10 minutes, as above. No opening pays for that handshake.
- Over HTTP/3 a connection without requests does not last that long: nothing keeps it alive, so QUIC ends it after 30 s
  without a packet, or sooner if the server says so. The one opened beside unread answers is no exception, so a request
  that comes later may open one more.

Eight files of 512 KB up, again and again, on a connection older than a minute, no limit of the line, 60 ms, the
slowest file (median of 40):

| Files | one connection | with the second |
|---|---|---|
| the first eight, which open it | 0.378 s | 0.378 s |
| eight more at once | 0.311 s | 0.312 s |
| and eight more at once | 0.314 s | 0.196 s |
| eight more after 5 s instead | 0.380 s | 0.257 s |

The second eight gain nothing when they follow at once: all of them went to the new connection, since the streams of
the first eight still counted on the old one.

`Limits::second` sets this. `Limited`, the default, is what is described above. `Never` leaves it out. `Crowded` opens
it at the start already, when a fifth request waits for the first connection. Both handshakes come at once then. Eight files of 512 KB up right after the start with 60 ms, the slowest
of them, over a real server (median of 20):

| Line | without | with |
|---|---|---|
| no limit | 0.380 s | 0.258 s |
| 400 Mbit/s | 0.397 s | 0.292 s |
| 200 Mbit/s | 0.418 s | 0.353 s |
| 100 Mbit/s | 0.522 s | 0.516 s |
| 30 Mbit/s | 1.301 s | 1.278 s |
| 10 Mbit/s | 3.530 s | 3.511 s |
| 5 Mbit/s | 6.924 s | 6.894 s |

Twelve small requests at the start take the same time with it (2 ms of difference at most, 60 and 200 ms, also at 5 and
10 Mbit/s), and memory differs by 0.3 MB at most. It is off because of what follows when the network dies without a
word 5 s after the start and punishes the third handshake within a minute: no answer for 80 s in 40 of 40 runs, and
0.32 to 0.35 s without it. That punishment is an assumption about some networks, not something measured on one.

Tried for small requests beside eight uploads, in the simulator only, one run of each case, and left off:

- At most 32 KB unsent in the socket, so that small requests need not wait behind files already there: 12 to 17 % less
  time, not enough for an option that not every system has. With 128 KB 0 to 8 %.
- With that, also a part of the window kept for small requests: up to 4 points more, but one file of 20 MB can take
  4 % longer.

## The first bytes in pieces (`fm`)

Links made for Xray may carry `fm`, its `finalmask` in JSON. This client does masks of the type `fragment` in
`tcp` and refuses everything else in `fm` by name: other types, `udp`, unknown fields, negative numbers, ranges
that run backwards, and all of it for Hysteria2. With XHTTP over HTTP/3 `fragment` is accepted and does nothing: it
is about TCP.

What the settings mean was measured on Xray 26.11.9 (23.12.2026) with a server that writes down sizes and times:

- The masks work below TLS and REALITY, in the order of the list: each cuts what the one before it wrote.
- `packets`: `tlshello` puts the first ClientHello into several TLS records; the second one, after a
  HelloRetryRequest, stays whole. `1-3` cuts the first to the third write into the socket, `1` only the first.
- `lengths`: bytes of the first piece, the second and so on; the last entry is for all further pieces.
- `delays`: milliseconds after each piece, also after the last one. Records of `tlshello`
  are one write if the only entry is 0 or there is none; with `0`, `0` or `0-5` each is a write of its own, which
  the next mask sees.
- `maxSplit`: at most so many pieces, the last with all that is left; empty pieces count. 0 is no limit.
- `5-9` is a random value for every use, and 9 is never drawn.

**An empty first record breaks the RFC.** `lengths` that begin with `0` ask `tlshello` for a TLS record with nothing
in it, which RFC 8446 (section 5.1) forbids for handshake records. OpenSSL takes it, servers in Go, Xray among them,
answer with an alert. This client sends it because the link asks for it.

The hello itself stays the same, so REALITY works with it. Silence of the server counts from the last piece. The
pauses are part of the time an opening has: a link with long ones ends with a timeout.

## A hello without ALPN (AnyTLS)

Some AnyTLS servers have an ALPN list of their own and refuse a browser's `h2` and `http/1.1` with the TLS alert
120. Then the connection is made once more without ALPN, and only if that succeeds, the certificate checked as
always, the next connections to this server start so, until the program ends. After a failure the next one offers
the browser's list again.

The price: no browser sends such a hello, so it can be told from one. And nothing protects the refusal: anyone on
the way can forge it and see one hello without ALPN for every connection he refuses. So only AnyTLS does it, where
such servers do not work otherwise, and never when the link names its own `alpn`.

## Names in links

Besides the names of their formats, links of these protocols are understood with others that people use:

- Hysteria 1: the password before the `@`, or as `auth_str` or `password`; speeds such as `20 Mbps`.
- TUIC: `congestion_controller`; `version`, which must be 5.
- Both, and Hysteria 2: `servername` for `sni`; `fingerprint` and `tls_fingerprint` for `pinSHA256`: the SHA-256 of
  the certificate, which is checked.
- AnyTLS: `security=none` still means TLS, without which the password's hash would be there to read.

Two names with different values are an error, with two exceptions. Over TCP any one of the names that switch the
certificate check off is enough (`insecure`, `allowInsecure`, `verify_cert_off`). And for Hysteria `mport`
replaces the port of the address. `sub_tag` and names that begin with `x_` are notes of converters and change nothing.

## One limit for all uploads

`Platform::ceiling` is off by default. With a `Ceiling` all uploads made with this `Platform` share one limit for
what waits in memory. At the limit a write waits, nothing is lost. One upload gets half of it at most, `n` get an
equal part each. Every stream may keep 32 KiB in any case, so the limit is the ceiling and 32 KiB for each stream.
Writes at the same moment may go beyond it by up to 32 KiB each.

A write that waits there is woken when there is room for it, not for every piece of its stream that leaves. So a small
write of a stream that already keeps nearly 32 KiB waits until about 16 KiB of them have left.

Several `Platform`s share the limit if each has a clone of it, one for every link, say. The limit for
[answers](#one-limit-for-answers-that-nobody-reads) is another one and is shared in the same way:

```rust
let ceiling = Ceiling::new(16 * 1024 * 1024); // what waits to be sent
let unread = Unread::new(64 * 1024 * 1024); // what waits to be read
for link in links {
    let mut platform = Platform::new(dialer.clone());
    platform.ceiling = Some(ceiling.clone());
    platform.unread = unread.clone();
    outbounds.push(outbound(&Link::parse(link)?.settings, &platform)?);
}
```

`ceiling.kept()` and `unread.kept()` say how much waits now. `tests/one_limit.rs` does this with two servers.

An upload keeps its part for as long as its server takes nothing. About ten such uploads may take nearly the whole
ceiling, and then every other one goes on with 32 KiB for each round trip: 2.6 Mbit/s at 100 ms.

How large it should be: one upload alone may keep up to 448 KiB by its own limit and gets at most half of the ceiling.
So below about 1 MiB the ceiling slows down even a single upload.

Uploads that reach the ceiling cost more of the processor, because they go out in smaller pieces. With 16 MiB and 50
uploads at once our client needed 18 to 28 % more processor time for each megabyte and 12 to 16 % less memory, and was at
most 1 % slower (XHTTP on ARM, 40 and 200 Mbit/s, round trips of 50 and 100 ms, measured on 30.12.2026).

It does not count:

- what the application has not read. That has [a limit of its own](#one-limit-for-answers-that-nobody-reads);
- what waits below the stream: in the queue of TLS, and for the wire of a connection that streams share;
- the copy of a stream's first piece, up to 16 KiB, and what its second try holds while the opening is silent: tens of
  KiB for a stream, and not for long;
- uploads over HTTP/3, Hysteria and TUIC, in part or as a whole, and UDP. These have limits of their own, see below;
- what is left of a stream after the application has dropped it. That has a limit of its own, 8 MiB for all such
  streams of a server. VLESS with encryption may keep as much again until its handshakes are over, and over HTTP/2 a
  part of that counts.

HTTP/3, Hysteria and TUIC have limits for each connection instead, all its streams together: one for answers that
nobody has read, and 4 MiB for uploads that the server has not confirmed. Both hold without a ceiling, too. For answers
it is:

- over HTTP/3 15 MiB. An answer that waits unread takes a part of that away from the other streams of its connection
  until it is read or dropped;
- over Hysteria 1, Hysteria 2 and TUIC 30 MiB. Beside three answers that wait unread up to 12 MiB of that are free for
  the others. When there is less is told under [Decisions](#decisions).

A UDP session keeps at most 64 datagrams and 512 KiB of their data in each direction for an application that is slow
to receive. A small one that came over QUIC may keep the network packet it was in, usually up to 1.5 KB, so 64 of them
hold up to about 100 KB.
Inside a stream more of them wait at the server. Over Hysteria and TUIC nothing can wait there, so the oldest are
thrown away, and `UdpReceiver::dropped` tells how many. What the application sends faster than the connection takes
it is dropped there, as by a socket, and not counted.

## One limit for answers that nobody reads

An upload can wait, but an answer cannot: a server may fill the windows it was given, over HTTP/2 6 MiB for a stream
and 15 MiB for a connection. A connection takes no new requests after 600 to 900 of them, unless `xmux` says otherwise,
but it stays while an answer on it is kept, so there may be many. Without a limit ten of them with two unread answers
each held 124 MiB (measured on 27.12.2026).

So all answers over HTTP/2 (XHTTP, gRPC and `http`) share one limit for what waits for the application: 64 MiB for the
whole process. `Platform::unread` takes another one, `Unread::new(bytes)`, which several `Platform`s may share.
`Unread::streams()` and `Unread::connections()` tell how many streams there are now and over how many connections they
go, `most_streams()` and `most_connections()` the most there have been. There are two bounds:

- Beyond the limit an answer goes that the application has not read for a second, first the one that it left first. To
  take a single byte is to read, and for a second after its first bytes an answer is in use, too. An answer that was
  read to the end of what had come is as old as the next byte that comes, so silence does not make it old. One that is
  read never goes, however slowly. So there may be more than the limit.
- With twice the limit a new stream waits. It has its connection and has not asked the server for anything. Those that
  are open go on, their uploads too. Whoever came first gets the first room. If the opening's deadline ends the wait,
  the error is `Reason::NoRoom`: the server was not asked, so nothing is known against it. `Unread::waiting()` tells
  how many wait now. While slow readers keep all that memory in use, the others wait as long as these downloads take.

Nobody knows what an answer will bring, so the second bound goes by a guess. In its first 2 s an answer counts as if
its window was full, 6 MiB, unless the application has read all there was before that. Later it counts as twice of what
waits of it, up to the same 6 MiB. All answers on one connection count as 15 MiB at most. So a hundred small requests
over one connection wait for nobody. Where a link gives every stream a connection of its own (`xmux`), 22 new ones go
at once with 64 MiB, 11 with 32 and 3 with 8. The next ones follow as soon as these are read, or after 2 s.

When an answer goes, the server hears that nobody wants the rest, and the upload of the same stream is over, too. The
other streams of the connection go on. The application still reads what had come as far as its stream, up to about 200
KiB, and then gets an error in place of an ordinary end, `Reason::Unread`. A write, a `flush` and a `shutdown` get the
same at once, also one that already waits. Whoever does neither hears of it the next time. The kind of the
`std::io::Error` is only `Other`; `DialError::from_io(stage, &error).reason` tells the reason.

What an application should know:

- A download on a long pause, a video for one, is the first to go when others need the memory. It should be able to
  begin again where it stopped.
- The server did nothing wrong, and another one would do no better.
- Neither bound is exact. The second one keeps back only new streams. Those that were open before may all begin to
  bring something at once, and each connection may then hold its 15 MiB. The limit does not hold that back: a hundred
  streams on 8 connections took up to 143 MiB, with 32 MiB as with 64 (measured on 30.12.2026).
- To wait for room takes time, and more with a small limit. 16 links were asked at once, 100 ms away. With 32 MiB the
  last answer came after 205 ms and not after 103. It took 308 ms if 8 of the servers took the request and were silent,
  and 2.2 s if 12 were. With 8 MiB and 3 silent servers it took 2.6 s. So look for a server that answers with fewer at
  once.
- A hundred answers of 8 MiB, each read with 1 MB/s, took 35 to 38 s with 32 MiB if all were asked for at once, and
  101 s if one came every 50 ms: whoever is first in line keeps back the others. Without the second bound it was 13 s.
- The bytes count, not the memory behind them. The first 64 KiB of an answer, like what waits above the connection,
  may take up to four times as much if the server cuts them into pieces of 4 KiB. The rest takes what it holds. And
  until the connection has its turn more may come of what the server was allowed to send.
- What waits above the shared connection does not count: the 200 KiB from above, for a moment up to 240, and so much
  for every open stream. With a hundred of them these are 23 MiB more than what counts, whatever the limit is.
- It costs processor time where the application falls behind, because what waits far behind is copied: without that,
  small TLS records would keep three times the memory. On ARM a gigabyte took 3 % more of it with TLS records of 16 KiB
  and 4 % more with smaller ones. With no line in front of the server, at 1.1 GB/s, it was 5 % more, and 5 % less
  speed. One that keeps up with 100 MB/s pays nothing that shows: 0.5 % on average at most, and 1.3 % at the edge of
  the error (measured on 30.12.2026).
- If the runtime that carried a connection ends, its answers do not count any more, but they stay in memory until the
  same `Outbound` opens its next stream, or until it is dropped with all its streams. To read them or to drop them
  alone does not help.
- Answers over HTTP/3, Hysteria and TUIC do not count and are never given up. There a connection holds 15 MiB at most
  over HTTP/3 and 30 MiB over Hysteria and TUIC, and nothing limits how many such connections there are.

## What the application must tell

The library does not watch the device. An application on a phone calls two functions of `Outbound`:

- `network_changed()` once for every change of network. The system tells the application: `NWPathMonitor`
  on iOS, `ConnectivityManager` on Android. Both also report when nothing changed, so compare with what
  was there before and call only for another interface or another own address. Put empty `NetworkNotes`
  into `Platform::network` first: the notes are about the former network.
- `revive()` when the process runs again after a suspension. It asks whether the connections are alive and
  does not replace `network_changed()`: if both happened, call both. Without the call, too, what came while the
  process was frozen is read first, over TCP and over QUIC, so a connection whose answer is already there is not given
  up. Over HTTP/2 the question may still stand in line behind an upload then, and there is no answer yet. The
  connection lives on if the line takes data again one to two seconds after the first time, or the server says
  something by then. Known limit: a living line that is slower than that is given up. After a freeze longer than its
  idle timeout the server has closed the connection itself, and nothing here helps. An opening is another matter: its
  time goes on during a freeze, and once it is over, the opening fails even if the answer is there.

Over XHTTP `packet-up` and `stream-up` on HTTP/2 neither sends anything by itself, with one exception: after
`network_changed()` a `PING` goes out on every connection where somebody waits, and if it is not answered they get
their error after 15 s. The connections there were count as doubtful: after `network_changed()` new requests go to
another one at once, and after `revive()` the next request tries them as after a pause. After `network_changed()`
one that no stream uses is closed, at once or with its last stream if it has not answered until then: nobody else
would ask it, so it would never take a request again. A `PING` goes right behind
whatever is sent next. An application that only waits learns nothing from `revive()`: known limit, as under "Silent
connections", unless `Limits::keep_alive` or the link's `hKeepAlivePeriod` is set: then a `PING` goes after that
much silence, and it gets its error. The second connection comes back with the first answer, not ahead of it.

A call by mistake is not free. `network_changed()` starts no handshake itself. `revive()` may start one, for the
second connection above, and a server bears only two questions without a request between them: call it for a real
suspension, not whenever the user comes back. After `network_changed()` over HTTP/2 new requests no longer wait
for the open connections, so the next one may open another. Over `packet-up` and `stream-up` it always does if no
stream was open: that connection is closed, though it may have lived, and the next request pays for a handshake.
Over the other modes and gRPC an unused connection is asked at once and stays if it answers. Hysteria2 goes on from
a new socket and gives up the connection if the server does not answer within 1 to 3 s, which on a bad network may
end one that lived.

Without the call only silence shows that the connections are dead. In `ci/netlab.py` (XHTTP, 80 ms there and
back, an application that waits 5 s and tries again after one more) a message right after a change of address
took 6.25 s, and with the call 0.29 s, or 0.46 to 0.57 s beside a download. The 6 s are the application's own
patience: with another it is another number.

No call helps when the own address and the interface stay and the connections are dead all the same: a change
of NAT, another network with the same address, any change under a VPN. There is nothing to tell then, and the
rules for silent connections below are all there is.

## What an executor must not do

Streams that share a connection share a lock, and some `Waker`s are called and dropped while it is held. So `wake`
may only put its task into a queue. Neither `wake` nor the drop of a `Waker` may poll a task or drop one that has a
stream of a shared connection, this one or another: it would wait for the lock for ever, or two threads for each
other's. Under a common `Ceiling` a connection that gives room back wakes the streams of the others, too, while it
holds its own lock.

tokio does neither. Its `wake` queues the task, and a task's future is dropped when it ends, is aborted or the
runtime shuts down, not with the last `Waker`. This was read in the source of tokio 1.52.3, 1.53.3 and 1.54.1. It is
for an executor of your own, and for a `Waker` of your own around another.

A shared connection lives in the runtime where its first stream was opened. When that runtime ends, all its streams end
with an error of the kind `Local`. The next stream makes a new connection in its own runtime.

## A server without UDP

`zray run` answers a SOCKS client's request for UDP before it asks the server. If the server then says that it relays
none, the client's TCP connection is closed, which ends its UDP (RFC 1928, 7), and a line in stderr tells why. Only
Hysteria 2 and servers of Hysteria 1 and TUIC that take no QUIC datagrams say so (TUIC with `udp_relay_mode=quic` needs
none). A server of Hysteria 1 that refuses every session, and one of VLESS, VMess, Trojan, Shadowsocks, AnyTLS or TUIC
with UDP switched off, look like a network that loses the packets. With several links the next one is not asked. UDP to
one target that is not allowed, such as port 443 with the flow `xtls-rprx-vision`, loses only its own packets.

## Silent connections (HTTP/2)

- A new request on a connection that was silent for a second waits for the answer to a `PING`, up to
  three round trips (300 ms to 3 s). After one and a half another connection is opened beside it, and the
  request takes whichever is ready first.
- XHTTP `packet-up` and `stream-up` do not wait for that. The `GET` goes out at once, and the application's
  data waits until the server says anything. After more than 10 s of silence a `PING` goes right behind the
  `GET`. If nothing comes for one and a half round trips, a `PING` follows and another `GET` goes out on
  another connection, a silent one if there is any and otherwise a new one; the first of them to get a word
  carries the stream, and the other is cancelled. No data was sent for it. If the other `GET` goes to a connection
  that has just opened or spoke within the last second, it does not wait for a word: it carries the stream at once,
  and the data goes right behind it. A server may answer that `PING` and
  begin its response to the `GET` only when the application's data is there. After one such case the next
  `GET` has a `PING` right behind it, and after two in a row these two modes ask first as well, as long as the
  settings live. `stream-one`, `http` and gRPC always do, because their only request has the data with it.
- When a request's own connection does not open, it asks a silent one that still takes requests in the same way
  before it fails. Not after a TCP connect without an answer or blocked UDP, but after any other reason: a refusal,
  silence in the TLS handshake, a spent budget. It opens no other meanwhile. If no answer comes, the
  application gets the reason why its own did not open, or a timeout if the time for the whole opening is over before
  that. One that was asked twice already without any data since gets the request without a question, see the end of
  this list. If that one is dead, the application gets its error later, as after any break, and it does not tell why
  the new connection did not open: only an observer sees that, in `AttemptFailed`.
- A request sent on a connection that had just answered may be lost with it. After a silence longer than the
  usual round trip, four times its variation (RFC 6298) and 150 ms for one lost packet (at most 4.5 s) it is sent
  again on another connection, if it may be (see below), and the response that brings data first counts. Headers alone do not: servers send them
  before the target has said a word. Any answer of the server ends the silence, so a slow target does not
  cause it. While only the target is silent the server is asked again after 1, 2 and 4 s, because the network
  may die meanwhile. After that, and over gRPC after the first two `PING`s, nobody looks any more. One connection saves all who wait, and until some server has said a word no other
  is opened for that. The silent connection and its streams stay.
- Known limits. If the first connection took seconds to open, a request lost on it is sent again only after up
  to 4.5 s: that long start counts as the usual round trip. A measurement that forgot it was tried and left
  out, on a 12 KB/s network it took the application's own queue for a dead network.
- An answer to a `PING`, or window that the server gives back, tells how much of the uploads has arrived and how
  fast. What is still on its way adds its time to that silence. If that is more than 4.5 s nothing is sent
  again: the line is slow, not dead. It cannot know a queue that others make on the same line, nor a line that
  has just become slow. Until something is measured it counts with 12 KB/s.
- `Limits::resend`, off by default, sends the start of TLS a second time, before any data of the application: a
  whole first write that is a `ClientHello` without 0-RTT, and only while nothing came back. Requests are never repeated,
  a `GET` neither: some links work only once. A piece of an XHTTP upload that the server refused is the one exception,
  see `packet-up` above. Everything else is sent once, and is lost with its connection,
  unless the application said with `Opening::with_replayable_start` that its first write may come twice (off
  by default). VLESS without encryption and Trojan can do it. Over gRPC such a first write has to fit a frame,
  16,367 bytes: a longer one is taken in parts, and then nothing is repeated. A `ClientHello` with a
  post-quantum key has about 1,800. WebSocket shares no connection and repeats nothing.
  Nothing of this happens without `Limits::resend`. It costs connections on networks that lose packets: 60
  runs in the simulator with 2 % loss took 82 to 89 instead of 60 to 62, with 5 % 79 to 93 instead of 64 to 68.
  Without loss, also at 12 KB/s, it took none more.
- While the first is still in doubt, the connection opened instead of it may be silent for 4.5 s: two silent
  connections mean a slow network rather than a dead one, and a third handshake would only make it slower.
  Over HTTP/2 that ends when nobody uses the first any more and it has not answered a `PING` for 4.5 s, plus the
  time of what was sent before: then it is dead rather than slow. The price, if nobody says that the network
  changed: if both die sooner than that, a request goes on to a third only then, or, if it has asked the second
  before, when that has been silent for the usual 1 to 3 s. While somebody still waits on the first (15 s, on a slow
  line with an upload up to 90 s), that is after 4.5 s, not after a fraction of a second. Over HTTP/3 the first
  counts as long as it is asked, whether anybody uses it or not.
  With 3 s a jammed 12 KB/s network got a third connection in the simulator, with 4 s it did not.
- Tried and left off: a second connection as soon as the only one is in use. In the simulator (80 ms there and
  back) a request right after a silent change of network took 0.24 s instead of 6.24 s, and eight uploads at
  once 1.2 s instead of 1.5 s, for one more handshake. But when both connections were in use at the change and
  the network punished the third handshake within a minute, there was no answer for that minute, where one
  connection had it after 6.24 s. An application that says that the network changed has the gain without it.
- `zray run` finds out by itself that the network changed: at every new client, and every second while there
  are clients, it asks the system which own address leads to the server's address of the last connection.
  Nothing is sent. Another own address, or one that was away and is back, counts as a change; what comes and
  goes on the other version of IP does not. A new IPv6 address of the same network counts only when the old
  one is gone. If the server has a name, the loss of the used version of IP counts too, when the own address
  is gone and the other version has a route. The notes about which hellos the network cuts are forgotten at a
  change. The library does none of this, see "What the application must tell". What `zray run` cannot see that
  way, so that only the silence shows it:
  - another network that gives the same address, if the old one was away for less than a second or while
    there were no clients;
  - a change of NAT or of anything else behind the own address;
  - any change under a VPN: the address of the tunnel stays.
- A silent connection stays for 30 s, but at least 15 s after the question, and takes requests again if it
  answers. Its streams are not broken sooner. New requests do not wait for it: they go to another connection. If
  another connection shows within that time that the network was away and is back, it has as long again as the
  pause was, because TCP repeats what was lost less and less often. After the application has said that the network
  changed it is 15 s in any case. `Limits::silence` sets how long it stays while nobody hears anything. Against
  real servers, gRPC and XHTTP, a delay of 50 ms and an application that waits 60 s, a pause of 20 s or of 23 s
  cost all of 640 requests that were under way with 20 s, and none with 30 s or with 45 s. The answers came 35 to
  36 s after the pause began: only then the servers' TCP sends again. An application that waits only 30 s loses
  them all the same. On a connection that is dead for good the error comes after 30 s.
- XHTTP `packet-up` and `stream-up` over HTTP/2 send a `PING` only right behind data of an upload or behind a request,
  after more than 10 s without a word from the server and with no other `PING` under way. Time alone sends none. So an
  application that writes something learns of a dead line from what it writes next, after about 30 s more
  (`Limits::silence`) and the time for the queue described below. The exceptions: a request after a pause whose
  answer is late, see above, which on a line that loses packets happens to living connections too; the end of an answer
  while an upload is still on its way; a `GET` that is cancelled when its answer is late already, if no other waits
  for one: then the `PING` goes behind the reset, and the connection is useful again or given up in time, like any other;
  and a change of network that the application reports, see above. An upload whose window is
  used up cannot send more, so its `PING` goes after 10 s without a word, once, and again only when data has gone out
  since. A target that does not read keeps its connection as long as the server answers that.
  Known limit, and longer than the 90 s that hold elsewhere: an application that only waits and sends nothing does not
  learn on a phone that the line is dead, however long it waits. If it needs to, it sets `Limits::keep_alive`, for
  example to 45 s, or the link has `hKeepAlivePeriod` in `xmux`: then a `PING` goes after that silence, and the error
  comes about 30 s later. On other systems TCP asks after 45 s. Linux closes the connection when it has heard nothing
  for 90 s, as soon as its next question is due: after about 90 to 135 s. macOS and Windows have their own number of
  questions, which makes up to about 11 minutes. These times are computed from the systems' defaults, not measured.
  If the application's `Dialer` has switched the keepalive of TCP on, its own times stay.
  A `GET` that gets no word from the server is a question as well, without any packet: after about 30 s the connection is
  given up. That counts only for a server that has begun a response before it had the application's data, which
  the first request after a pause of a second shows. Until then, and with a server that waits for its target, such
  a request says nothing. If that `GET` is cancelled, the next one that went out since the server's last word takes its
  place, and its time counts from its own beginning.
  Known limit: such a server may later hold the headers of a response for longer, because its target is slow or because
  its settings changed. If it says nothing else on the connection for about 30 s, a living connection is given up, and
  every stream on it gets an error.
  Known limit: if the line dies while an upload rests, or right behind its last data, that data is not asked about. On
  Linux and Android the system gives up after 90 s, elsewhere only when its own repeats are over, unless more data
  follows. That limit of 90 s counts also for a living server that reads nothing for so long: it loses its connection.
  Nor does a `POST` of `packet-up` without an answer count against the connection: while a target does not read, a living
  server may hold that answer back.
- What follows is about `stream-one`, `http` and gRPC; the times after a question hold for all.
  While the server has not confirmed all we sent, 10 s of its silence bring a `PING`, one for the same data. Without
  it an upload on a connection that died waited for the usual `PING`: 60 s in the simulator, 345 s over gRPC. Now
  it gets its error after about 30 s (`Limits::silence`, never less than 25 s), plus the time the data on its way
  needs at the measured rate, at most 45 s. If answers of the last minute have shown the rate, it may be more, up to 90
  s of silence in all: a living line of 12 KB/s behind a megabyte was silent for up to 59 s between two lumps. The rate
  is what the line did lately, a pause that is over included. One that lasts does not make a line slow, so a server that
  is gone while the line was fast is still given up after about 30 s, but one that goes within seconds of such a pause,
  or while the line is slow, after up to 90 s. What counts is what was on its way at the server's last word, also if it
  was sent after the `PING`, because what was lost goes out again behind it. Of what was sent into the silence before
  the `PING` only that counts which the line would not have carried since, so an application that writes a little at a
  time, and evenly, gets no more time. Known limit: one that wrote little and then much at once, any time before the
  `PING`, looks like a slow line: after 1 KB a second, 45 KB keep a dead connection beside a living one for about 60 s
  if they come right after the server's last word, and for 90 s if they come 40 s later. A target that reads slowly
  looks like a slow line, unless the answer to a `PING` has shown lately that the server has it all. When another
  connection has heard the server meanwhile, it is 15 s after the question, plus the same time for the queue, but never
  longer than without the other connection, nor than 90 s after the last word. Known limit: if the question goes out q
  seconds after that word, the queue has 75 - q seconds at most, so a living upload with a large burst after a rest may
  be given up just before its answer. Without a rate from the last minute nothing is added. So a connection that is dead
  beside a living one gets its error 16 to 25 s after the end of the network, depending on when the question goes out,
  and later on a slow line: at 12 KB/s with 64 KB on their way about 5 s later, with 0.9 MB after about 90 s in all.
  Where no `PING` is left the keepalive asks, after 45 s: under an application that writes 1 KB a second the error came
  after 57 to 82 s. If the others heard nothing for long either, the connection has as long again from their first word
  on, whatever the line, and that may end after those 90 s. Known limit: a line that has just turned slow is not
  measured as slow yet. If its first silence lasts longer than those 15 s, the living connection is given up. Known
  limit: a target that takes at once what has waited for it makes the line look fast. At 12 KB/s, beside new requests,
  with packets lost for 5 or 10 s, 9 of 90 uploads broke, all of them without the time for the queue; when the target
  had read nothing for 75 s before, it was 22 of 30.
  Over gRPC it is one of the two `PING`s that a server is sure to bear until it sends data. When they are used up,
  data that does not leave the system counts as the question, and if all has left, only the next keepalive tells:
  then the error still takes up to 345 s, and up to 45 s more for the data on its way.
  Data that the system takes after a second of silence counts as a sign of life only from the second time on, a second
  or more after the first: the room may have been there all along. Linux took half a megabyte 25 s after the server
  was gone, and an upload with `Limits::silence` of 30 s got its error after 55 s. A line that is only slow takes again.
  The first time, if it comes when the connection is about to be given up, puts that off until 2 s later, once until
  the server says something, and not after `network_changed()`: the process may have been frozen, and nobody has given
  the line anything to take.
  Known limit: on a line that was fast and suddenly lets the system take only every 16 s or less often (every 13 s
  with 20 s) the second time comes too late, and the upload breaks. Where the line was measured to be slow the queue
  has its time.
  An upload of a megabyte a second, 15 times each, with 20 s and with 30 s: over XHTTP behind nginx, without a delay, 6
  and 15 came whole through a pause of 15 s. Of a pause of 20 s with a delay of 50 ms it was none and all over XHTTP.
  Known limit: over gRPC, where nobody else heard the server in between, it was none with 30 s either, because TCP sent
  again only after 33 s; with 35 s it was all.
  Known limit: a living server may say nothing for longer than that. Six uploads shared a fast line that suddenly got
  slow, six times: at 25 KB/s for each, behind a queue of 30 s, 6 of 6 came whole with 30 s and 4 with 20 s; at half of
  that, behind a queue of 60 s, 2 with 30 s and none with 20 s. There the server was silent for up to 52 s. That was
  before the rate of the last minute counted.
  The rule about data that the system takes never came into play on these lines: that it may break a living upload is
  known only from the tests of the state machine.
  Measured against real servers: a large upload whose packets begin to disappear got its error after 25 to 26 s with
  every transport while `Limits::silence` was 20 s; without the `PING` there was none within 45 s. gRPC servers of
  eleven versions, from the oldest to the newest in `lab/servers.json`, keep such a connection while the target says
  nothing for 50 s. A longer silence was not measured.
- A new connection whose TCP handshake got no answer within 8 s is tried once more, up to a second later
  (rolled, so that clients which lost the network together do not come back together), while a request that
  waits for it has time and handshakes left, if the server has answered before on this network. All who wait
  share that try, also more than one connection takes. If it fails as well they get its error, and only a new
  request begins another connection, until the server is heard again. So a request survives about 12 s without
  a network, but not 20 s. `Limits::tries` sets how many tries there are: with two it survives 20 s, at the
  price of one more connection every time the network stays away longer. In the simulator a pause of
  10 s cost 9 of 19 requests without it, and none now. A handshake that got stuck later is
  not repeated. When the application says that the network changed, requests do not wait for a connection that
  was still opening: they get a new one at once.
- `Limits::knock` is for a program that has nothing better to do than to wait, as `zray run`; it is off by default, because a choice between
  servers wants to hear of a dead one soon. With it a TCP connection that got no answer within `connect` is
  closed and replaced by a new one until the opening's own time is over, and `tries` has no say. Only silence on TCP
  is repeated: a refusal is told at once, and no handshake is spent. Requests that share a connection knock with one
  at a time for all, at most seven a minute in the simulator, however many ask. `zray run` waits 30 s and replaces
  a connection after 15 s. The price: a dead server is reported after 30 s, not 8, and as many more requests wait
  at the same time. Over HTTP/3 the silence is that of UDP, also where a port is closed: QUIC does not believe
  the network's word for that. An attempt takes 5 s there, so there are up to nine a minute, and where UDP is
  closed altogether `zray run` with a single link says so after 30 s. A server with several addresses does not wait for a silent one: the next address joins after
  300 ms, whatever the limits are, and both versions of IP take turns. Over QUIC every address costs a handshake of
  the opening's budget: with a budget of one only the first is tried, and as many are spent as were begun
  before one answered, three at most: also by addresses that work, when the handshake and the login take longer than
  300 ms. An address that answers and refuses ends the search, but those under way are waited for, up to 5 s if they
  are silent.
- With several links in its file `zray run` asks the next servers, at most four in one search, when the one in use
  refused or did not answer for 8 s. One request searches for all. The first server that answers serves them, and
  takes over if the old one refused or stays silent for 8 s more: after a pause of the network any server may be
  the first to come back. Until then the old one is asked first and gets 1 s. Requests that wait already go to the
  one that was found as well. After 30 s without requests the 8 s begin anew, but the third such silence is the
  last. Without a network nobody answers, and the wait goes on. `-index` keeps it to one link. Two things it does
  not see: most protocols do not tell that the server does not know the user, so an opened connection counts as an
  answer; and a shared connection whose server died must first be given up as silent before the 8 s begin. A UDP
  session of Shadowsocks opens without its server, so it is no answer either: such servers are chosen by TCP only.
- Without a route, or when the server's name does not resolve, `zray run` tells it at once, as before: only a
  silent TCP connection is waited out. A server given by name does not survive a pause in which names do not
  resolve.
- How many connections that makes with the usual settings, on a good network and on one that loses 3 % of the
  packets, for pauses of 3 to 30 s and for a network that never comes back, in the simulator: up to 12 requests
  that come together take at most 3, with the one that was there before; 28 requests within 20 s take at
  most 4. The fourth comes when more requests have gathered than one connection takes (16 to 32, rolled), or
  when a new request finds the tries used up. There is no bound for an application that goes on asking while
  the network is away: its new requests begin new connections. A test holds these numbers.
- gRPC servers by default hang up on a client that sends `PING` more often than every five minutes while
  no data goes. So gRPC asks an open silent connection after 330 s, not 45, and it sends no
  more than two `PING`s with requests before the server sends something. The other transports send up to three
  more while a request waits for its target, and up to three behind a window that stays closed after an answer. So in
  one silence, until headers or data come, a server gets eight at most, or two over gRPC, and besides them only those of
  the keepalive. The numbers (5 minutes, 2 strikes)
  are the defaults in gRPC's public keepalive guide (grpc.io/docs/guides/keepalive and `doc/keepalive.md`);
  no reference server was tried.
- A request that waits for one connection asks the others, too, but leaves an unused one the second of those two
  `PING`s for a request of its own. When both are used up and it was silent for 30 s, a new connection is opened
  instead: nobody could tell whether the network has forgotten the old one, and a body that must not be sent twice
  would wait about 60 s to find out. If the server refuses the new one, the old one gets the request after all. If
  nobody answers the new one, it does not: the request fails with that. After a shorter silence, and on a connection
  that other streams use, a request still goes out without a question once the two are used up. Only when its
  own connection did not open, or died before the request, it does not go to one that other streams use and that was
  silent for 30 s: something should have been heard there by then, and the application gets the reason at once.
- A known limit: a stream whose application has gone gives its place on a full connection to a new request even if
  there is another connection that nobody uses and that was silent for 30 s, and what the server has not passed on of
  its upload may be lost without a word. The other way round the new request could be lost: the full connection is
  known to be alive, the silent one is not, and what must not be sent twice would not get a second chance.
