# The Send Path

How an application write becomes bytes on a socket. Read this before changing
anything in `quic_connection`'s send regions, or when a packet count moves and
you need to know which stage produced it. Functions are named rather than
located by line, so this survives the file changing underneath it.

`docs/RECV_PATH.md` covers the other direction.

## The short version

```
quic:send_data/4
  -> quic_connection:do_send_data/5        admission, flow control, fragmentation
     -> queue_stream_data/5                when blocked: park it, priority queue
     -> send_stream_chunk_run/8            bulk: many chunks, one bookkeeping pass
     -> send_app_packet_internal/3         one frame, maybe coalesced
        -> send_app_packet_now/3           encrypt, protect, count, hand to socket
           -> flush_socket_batch/1         GSO batch leaves the process
```

## Stage by stage

**`do_send_data/5`** is the entry point for a stream write. It first admits the
write against the connection's 16 MiB send-queue ceiling, before anything is
sent: a write that would cross it is refused whole with `send_queue_full`, and
the connection state is left untouched. Async writes are always admitted. An
admitted write then goes through connection and stream flow control, and is
fragmented when larger than one packet can carry. It is sent now, or queued
because the congestion window or the peer's window has no room.

A write is also queued when its stream still has data waiting, whatever room
the window has. A stream's writes therefore
leave in the order they were made. Without this a small write, a FIN sent on
its own most of all, went out ahead of the stream's queued data.

**`queue_stream_data/5`** keeps a write that cannot go now. It never refuses:
part of the write may already be on the wire by then. New data waits in
`quic_stream_queue` (`send_waiting` in the state): one queue per stream, in
offset order, and a schedule of the streams that may send, by urgency (RFC
9218, 0 to 7) and then in the order the data was queued. When you change
something here, move the stream and not its data: that is what keeps the data
in order when a window opens or closes, a priority changes or an entry is
split. Lost data waits apart, in `send_queue` (`quic_pqueue`).
`send_queue_bytes`, `send_queue_count` and `send_queue_version` cover both; the
count, not the byte total, decides emptiness, because a FIN-only entry carries
no bytes.

**`process_send_queue/1`** drains after an ACK opens the window, after pacing
releases, or on a burst continuation. `next_to_send/1` picks the most urgent
entry, lost data first within one urgency, and it is sent under the burst
budget and the congestion controller's approval. What holds an entry back
decides what happens next:

- The stream's own window: the stream leaves the schedule until its
  MAX_STREAM_DATA, and the drain goes on with the others.
- The connection's window: only lost data and FINs without data still go,
  since neither needs credit (RFC 9000 Section 4.1).
- Congestion control, pacing or the burst budget: the unsent rest goes back
  first of its stream, and the drain stops.

**When the send side of a stream is done.** A stream's send side ends when the
peer has acknowledged its FIN and all of its data (RFC 9000 Section 3.1, "Data
Recvd"). `settle_fin_ack/2` runs when a FIN is acknowledged. If data of the
stream is still in flight or queued, the stream waits in `pending_fin_reclaim`;
a local RESET_STREAM_AT waits the same way in `pending_send_reset_at`.
`complete_parked/3` looks again at a waiting stream only when an ACK covers
some of its data, and `handle_pto_timeout` checks all of them. A stream that
finishes or is reset leaves both maps in `mark_send_done_and_reclaim/2`.
That is also where a stream that asked with `quic:notify_stream_acked/2` and
was never reset has its `{stream_acked, StreamId}` sent to the owner.

**`send_stream_chunk_run/8`** is the bulk path. Once the first full-size chunk
is approved, as many further chunks as congestion control, pacing and the burst
budget allow are approved up front, sealed, and handed to the socket in one
loop, with loss, congestion, packet-number and counter bookkeeping updated once
for the whole run. It rebuilds `#state{}` once per run rather than once per
packet, which is what makes bulk transfer cheap.

**`send_app_packet_internal/3`** is the single-frame entry. With coalescing on
it accumulates into `pend_payload` so several small sends share one packet;
with coalescing off it goes straight to `send_app_packet_now/3`. A payload that
would exceed the remaining budget flushes the pending packet first.

Coalescing is on while several writes taken from the mailbox together are sent,
and for the whole of a send-queue drain, so the tail of one queued write waits
for the next one. A large write that finds a packet pending first fills the room
left in it, then sends its full-size chunks; the pending frames stay ahead of
its data, so a stream's writes still leave in order.

**`send_app_packet_now/3`** is where a packet is actually built: select keys by
role, assign the packet number from `pn_app`, encrypt, apply header protection,
update the congestion controller and loss tracker, bump counters, and hand the
datagram to the socket layer. It matches `app_keys = {ClientKeys, ServerKeys}`
in its head, so it cannot run before the handshake installs keys.

**`flush_pending_packet/1`** emits whatever coalescing accumulated.
**`flush_socket_batch/1`** pushes the socket layer's batch out, which is where
GSO super-datagrams leave on Linux. Anything queued but unflushed sits until
the next event on the connection, so handlers that queue must flush.

## Things that surprise people

- **Two write paths, not one.** Bulk stream data goes through
  `send_stream_chunk_run/8`; everything else (ACKs, control frames, small
  writes) goes through `send_app_packet_internal/3`. They meet at
  `send_app_packet_now/3`.
- **Coalescing is a send-side field named `coalesce`**, distinct from
  `delivery_coalescing`, which is a receive-side owner-message option.
- **The queue is not FIFO.** It is eight buckets by urgency, and a requeued
  remainder goes to the front of its bucket rather than the back, so a partly
  sent chunk is not overtaken.
- **A write can be queued while the window has room.** That is the ordering
  rule above, not a stall: the entry is behind data that already waits for the
  same drain.
- **Checking a waiting stream is not free.** `send_pending/3` scans the
  in-flight packets, then the send queue. Keep it off any path that runs for
  every waiting stream on every ACK; that was issue #595.
- **Counters are the contract.** `quic_regression_SUITE` gates on
  `packets_sent` and `retransmits`, never on a rate. If a change here moves
  packet counts, that gate is what notices.
