%%% -*- erlang -*-
%%%
%%% QUIC Connection State Machine
%%% RFC 9000 - QUIC Transport
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @doc QUIC connection state machine implemented as gen_statem.
%%%
%%% This module manages the lifecycle of a QUIC connection, handling:
%%% - TLS 1.3 handshake via CRYPTO frames
%%% - Packet encryption/decryption at each level
%%% - Stream management
%%% - Flow control
%%% - Timer management
%%%
%%% == Connection States ==
%%%
%%% idle -> handshaking -> connected -> draining -> closed
%%%
%%% == Messages to Owner ==
%%%
%%% {quic, Conn, {connected, Info}}         where Conn is the connection pid
%%% {quic, Conn, {stream_data, StreamId, Data, Fin}}
%%% {quic, Conn, {stream_opened, StreamId}}
%%% {quic, Conn, {closed, Reason}}
%%%
%%% == Layout ==
%%%
%%% This module is large. Navigate by section banner, in this order:
%%%
%%% - API, gen_statem callbacks, State Functions, Common Event Handling
%%% - TLS handshake; PSK validation and the session ticket store;
%%%   TLS handshake continued (server flight, tickets)
%%% - Packet send layer: frames and payloads become packets, all levels
%%% - Frame classification; Packet Processing (decrypt, parse, batched
%%%   receive); TLS message driver, which is the handshake's second half
%%%   and is reached from packet processing
%%% - Stream Processing; Socket I/O; ACK emission and decimation;
%%%   Delivery to the owner; Frame classification for ACK policy
%%% - Reclaimed-stream tracking; Send path; Send queue and priority queue
%%% - Retransmission; the timer sections (PTO, idle, keep-alive, pacing)
%%% - Key update; migration and path validation; PMTU discovery
%%%
%%% Two walkthroughs trace the hot paths end to end, naming functions
%%% rather than line numbers: docs/SEND_PATH.md and docs/RECV_PATH.md.
%%%
%%% `#state{}' lives in quic_connection_state.hrl and has 194 fields.
%%% When changing one, grep for the field name: most are touched in
%%% several regions.
%%%

-module(quic_connection).

-behaviour(gen_statem).

-include("quic.hrl").
-include("quic_qlog.hrl").
-include_lib("kernel/include/logger.hrl").
-define(QUIC_LOG_META, #{
    domain => [erlang_quic, connection], report_cb => fun quic_log:format_report/2
}).

%% A PATH_RESPONSE and a PATH_CHALLENGE in an unpadded 1-RTT packet.
-define(SHORT_PROBE_ANSWER_SIZE, 60).

%% Minimum CRYPTO payload bytes to split out when the anti-amplification
%% limit leaves less room than a full Handshake packet (RFC 9000 §8.1).
%% Small enough that a single unpadded Handshake ACK (~45 B -> ~135 B
%% budget) advances the flight, large enough to avoid tiny-packet churn.
-define(MIN_CRYPTO_SPLIT_BYTES, 16).

%% Paths a server keeps for addresses that probed it.
-define(MAX_PROBED_PATHS, 4).

%% PATH_CHALLENGE frames of one received packet that are kept and answered. A
%% peer SHOULD NOT put more than one in a packet (RFC 9000 Section 8.2.1). An
%% excess of them is dropped as Section 21.9 allows: erratum 8875 names
%% PATH_CHALLENGE among the frames that applies to.
-define(MAX_PATH_RESPONSES, 64).

%% Newest packets in a row that have to come to another address of ours before a
%% CID of ours is taken as used there (belongs_elsewhere/3).
-define(HOME_MOVES_AFTER, 4).

%% CIDs of ours whose address is kept before those of retired ones go. At most
%% 8 are active.
-define(MAX_HOMES, 16).

%% Challenges a path keeps when the peer moves to it after probing it: the
%% last full one, two short ones and a few that were sent again.
-define(MAX_CARRIED_CHALLENGES, 6).

%% Replacements issued for retired connection IDs per interval: four full
%% rotations of what the peer may hold.
-define(CID_REISSUE_BURST, 32).
-define(CID_REISSUE_INTERVAL_MS, 1000).

%% Delay from connected to the one-off fullsweep of the handshake garbage.
-define(SETTLE_GC_MS, 5000).

%% How long a hand_over/3 waits for the old owner's events.
-define(HAND_OVER_TIMEOUT, 5000).

%% Suppress warnings for helper functions prepared for future use
-compile([{nowarn_unused_function, [{send_handshake_ack, 1}, {contains_non_probing_frame, 1}]}]).

%% Dialyzer nowarn for functions prepared for future use and unreachable patterns
%% (code structure supports multiple ciphers/paths not yet exercised)
-dialyzer(
    {nowarn_function, [
        send_initial_ack/1,
        %% Reachable from the new TLS_SERVER_HELLO handler via the
        %% selected_psk_identity branch — but no eunit path currently
        %% exercises a PSK handshake end-to-end. The forthcoming
        %% quic_psk_e2e_SUITE drives this code; drop these
        %% suppressions once the suite lands.
        validate_client_psk_selection/3,
        validate_client_psk_selection/5,
        notify_owner/2
    ]}
).
-dialyzer([no_match]).

%% API
-export([
    start/4,
    start_link/4,
    start_link/5,
    connect/4,
    send_data/4,
    send_data/5,
    send_data_async/4,
    set_stream_flow_control/3,
    hold_peer_streams/1,
    hold_peer_streams/2,
    mailbox_over/2,
    release_credit/1,
    stream_consumed/3,
    stream_flow_control/3,
    consume/3,
    notify_send_ready/1,
    notify_fins_acked/1,
    send_datagram/2,
    datagram_max_size/1,
    datagram_stats/1,
    open_stream/1,
    open_unidirectional_stream/1,
    close/2,
    close_stream/3,
    reset_stream/3,
    reset_stream_at/4,
    set_stream_reliable_size/3,
    notify_stream_acked/2,
    stop_sending/3,
    handle_timeout/1,
    handle_timeout/2,
    process/1,
    get_state/1,
    peername/1,
    sockname/1,
    peercert/1,
    server_name/1,
    set_owner/2,
    set_owner_sync/2,
    hand_over/3,
    setopts/2,
    get_send_queue_info/1,
    get_path_stats/1,
    %% Connection statistics (for liveness detection)
    get_stats/1,
    %% Whether a certificate's key can sign for it
    check_signing_key/2,
    check_credentials/2,
    %% 0-RTT accessors (RFC 9001 §4.6)
    has_early_keys/1,
    early_data_accepted/1,
    %% Peer transport parameters
    get_peer_transport_params/1,
    %% Transport-level PING
    send_ping/1,
    %% Key update (RFC 9001 Section 6)
    key_update/1,
    %% Connection migration (RFC 9000 Section 9)
    migrate/1,
    migrate/2,
    %% PMTU Discovery (RFC 8899)
    get_mtu/1,
    %% Server mode
    start_server/1,
    %% Stream prioritization (RFC 9218)
    set_stream_priority/4,
    get_stream_priority/2,
    %% Congestion control
    set_congestion_control/2,
    %% Stream deadlines
    set_stream_deadline/4,
    cancel_stream_deadline/2,
    get_stream_deadline/2,
    %% Connection ID management (RFC 9000 Section 5.1)
    issue_new_connection_ids/1
]).

%% gen_statem callbacks
-export([
    init/1,
    callback_mode/0,
    terminate/3,
    code_change/4,
    format_status/1
]).

%% State functions
-export([
    idle/3,
    handshaking/3,
    connected/3,
    draining/3,
    closed/3
]).

%% Test exports
-ifdef(TEST).
-compile([export_all, nowarn_export_all]).
-endif.

%% TLS handshake states (client)
-define(TLS_AWAITING_SERVER_HELLO, awaiting_server_hello).
-define(SHORT_RESERVED_BITS(FirstByte), ((FirstByte) band 16#18 =/= 0)).
-define(TLS_AWAITING_ENCRYPTED_EXT, awaiting_encrypted_extensions).
-define(TLS_AWAITING_CERT, awaiting_certificate).
-define(TLS_AWAITING_CERT_VERIFY, awaiting_certificate_verify).
-define(TLS_AWAITING_FINISHED, awaiting_finished).
-define(TLS_HANDSHAKE_COMPLETE, handshake_complete).
-define(K_INITIAL_RTT, 333).
-define(PATH_VALIDATION_INITIAL_PTO, 1000).

%% TLS handshake states (server)
-define(TLS_AWAITING_CLIENT_HELLO, awaiting_client_hello).
-define(TLS_AWAITING_CLIENT_CERT, awaiting_client_cert).
-define(TLS_AWAITING_CLIENT_CERT_VERIFY, awaiting_client_cert_verify).
-define(TLS_AWAITING_CLIENT_FINISHED, awaiting_client_finished).

%% TLS alert codes live in include/quic.hrl now (?TLS_ALERT_*).

%% Max pending data entries before connection is established (prevents memory exhaustion)
-define(MAX_PENDING_DATA_ENTRIES, 1000).

%% Client Initial retransmission while the handshake has not completed.
%% Recovers a stalled handshake, including the case where a server defers
%% part of its flight under the anti-amplification limit (RFC 9000 §8.1):
%% re-sending the (padded) Initial lifts the server's received-byte budget
%% so it can flush the deferred flight. Backoff doubles from the base up
%% to the cap. Localhost handshakes complete well under the base, so the
%% timer is cancelled by the state change and never fires.
%% 200 ms base keeps a lossy handshake moving at something closer to
%% PTO cadence on low-RTT paths; 12 attempts bound the total effort to
%% roughly half a minute before the connect timeout owns the outcome.

%% Max send queue size in bytes (16 MB default) - prevents memory exhaustion from queued data
-define(MAX_SEND_QUEUE_BYTES, 16777216).

%% Estimate packet overhead (header + AEAD tag + frame header).
-define(PACKET_OVERHEAD, 50).
-define(RETRANSMIT_OVERHEAD, 50).
%% Type, stream ID, offset and length, each at its largest.
-define(MAX_STREAM_FRAME_HEADER, 25).

%% Bounds on the client Finished retransmission interval. The floor keeps
%% a near-zero PTO from spinning; the ceiling keeps a long RTT estimate
%% from parking the flight past the idle timeout.

%% Max additional datagram messages drained from the mailbox in one
%% connected-state receive pass (see drain_recv_msgs/2).
-define(RECV_DRAIN_MAX, 64).

%% Max receive buffer size in bytes (32 MB total across all streams) - protects against malicious peers
-define(MAX_RECV_BUFFER_BYTES, 33554432).
%% What a reassembly entry costs on top of its data, charged against the
%% cap (RFC 9000 §21.7): a gb_trees node and its binary.
-define(REASSEMBLY_ENTRY_BYTES, 64).

%% Per-level cap on out-of-order CRYPTO reassembly (RFC 9000 §7.5). A
%% legitimate handshake flight is a few KB; bound buffered bytes and the
%% number of out-of-order fragments so a peer cannot grow memory before
%% the handshake completes. Over-limit closes with CRYPTO_BUFFER_EXCEEDED.
-define(MAX_CRYPTO_BUFFER_BYTES, 262144).
-define(MAX_CRYPTO_BUFFER_ENTRIES, 2048).

%% RFC 9001 §6.6 / Appendix B AEAD confidentiality limit for the AES-GCM
%% suites (the only ones negotiated): force a key update before
%% encrypting 2^23 packets under one key.
-define(AEAD_CONFIDENTIALITY_LIMIT, 16#800000).
%% A key update starts before the limit, and the connection closes if the
%% peer has not confirmed one by the second mark. The room left covers what
%% goes out between two events, and the close itself.
-define(KEY_UPDATE_AT, (?AEAD_CONFIDENTIALITY_LIMIT - 16#80000)).
-define(KEY_CLOSE_AT, (?AEAD_CONFIDENTIALITY_LIMIT - 16#40000)).

-include("quic_connection_state.hrl").

%% What a QUIC variable-length integer can carry (RFC 9000 Section 16).
-define(IS_VARINT(N), (is_integer(N) andalso N >= 0 andalso N =< 16#3FFFFFFFFFFFFFFF)).

%% RFC 9000 Section 9: a client MUST discard packets from an unknown server
%% address. With the adapter backend the addresses are the caller's own.
-define(UNKNOWN_SERVER(Udp, IP, Port, S),
    ((Udp =:= udp orelse Udp =:= udp_batch) andalso
        {IP, Port} =/= S#state.remote_addr andalso
        not is_map_key({IP, Port}, S#state.server_addrs) andalso
        (S#state.cfg)#conn_cfg.client_socket_backend =/= adapter)
).

%%====================================================================
%% API
%%====================================================================

%% @doc Start an unlinked QUIC connection process.
%% Used by `quic_happy' when `quic_conn_sup' is not running (for example
%% during early `-proto_dist quic' boot before the `quic' application
%% starts). Pass `monitor_owner => true' so the connection closes when
%% its owner exits.
-spec start(
    binary() | inet:hostname() | inet:ip_address(),
    inet:port_number(),
    map(),
    pid()
) -> {ok, pid()} | {error, term()}.
start(Host, Port, Opts, Owner) ->
    gen_statem:start(?MODULE, [Host, Port, Opts, Owner, undefined], statem_opts(Opts)).

%% @doc Start a QUIC connection process.
-spec start_link(
    binary() | inet:hostname() | inet:ip_address(),
    inet:port_number(),
    map(),
    pid()
) -> {ok, pid()} | {error, term()}.
start_link(Host, Port, Opts, Owner) ->
    start_link(Host, Port, Opts, Owner, undefined).

%% @doc Start a QUIC connection with optional pre-opened socket.
-spec start_link(
    binary() | inet:hostname() | inet:ip_address(),
    inet:port_number(),
    map(),
    pid(),
    gen_udp:socket() | undefined
) -> {ok, pid()} | {error, term()}.
start_link(Host, Port, Opts, Owner, Socket) ->
    gen_statem:start_link(?MODULE, [Host, Port, Opts, Owner, Socket], statem_opts(Opts)).

%% @doc Initiate a connection to a QUIC server.
%% This is a convenience wrapper that starts the process and initiates handshake.
-spec connect(
    binary() | inet:hostname() | inet:ip_address(),
    inet:port_number(),
    map(),
    pid()
) -> {ok, reference(), pid()} | {error, term()}.
connect(Host, Port, Opts, Owner) ->
    case start_link(Host, Port, Opts, Owner) of
        {ok, Pid} ->
            ConnRef = gen_statem:call(Pid, get_ref),
            {ok, ConnRef, Pid};
        Error ->
            Error
    end.

%% @doc Start a server-side QUIC connection.
%% Called by quic_listener when a new connection is accepted.
-spec start_server(map()) -> {ok, pid()} | {error, term()}.
start_server(Opts) ->
    gen_statem:start_link(?MODULE, {server, Opts}, statem_opts(Opts)).

%% An idle connection process never garbage-collects on its own, so the
%% garbage produced by the handshake (~170 KiB measured) stays pinned to
%% its heap indefinitely; with tens of thousands of mostly-idle
%% connections that dominates the VM footprint. Hibernating after a
%% quiet period runs a fullsweep GC and shrinks the process to a few
%% KiB. Busy connections are unaffected (the timer only fires after
%% `hibernate_after' ms without any event).
statem_opts(Opts) ->
    Hibernate =
        case maps:get(hibernate_after, Opts, 5000) of
            infinity ->
                [];
            T when is_integer(T), T > 0 ->
                [{hibernate_after, T}]
        end,
    case maps:get(fullsweep_after, Opts, undefined) of
        undefined -> Hibernate;
        N when is_integer(N), N >= 0 -> [{spawn_opt, [{fullsweep_after, N}]} | Hibernate]
    end.

%% Set here and not as a spawn option: spawn_opt drops min_bin_vheap_size
%% when no other heap option comes with it (erlang/otp#11840).
set_min_bin_vheap_size(Opts) ->
    case maps:get(min_bin_vheap_size, Opts, undefined) of
        undefined ->
            ok;
        N when is_integer(N), N >= 0 ->
            _ = process_flag(min_bin_vheap_size, N),
            ok
    end.

%% @doc Send data on a stream.
-spec send_data(pid(), non_neg_integer(), iodata(), boolean()) ->
    ok | {error, term()}.
send_data(Conn, StreamId, Data, Fin) ->
    send_data(Conn, StreamId, Data, Fin, infinity).

%% @doc Like send_data/4, giving up with `{error, timeout}' after Timeout.
-spec send_data(pid(), non_neg_integer(), iodata(), boolean(), timeout()) ->
    ok | {error, term()}.
send_data(Conn, StreamId, Data, Fin, Timeout) ->
    case is_boolean(Fin) andalso is_iodata(Data) of
        true ->
            try
                call(Conn, {send_data, StreamId, Data, Fin}, Timeout)
            catch
                exit:{timeout, _} -> {error, timeout}
            end;
        false ->
            {error, badarg}
    end.

%% Bad arguments are refused here, in the caller: once in the connection
%% process they would take it down, with every stream on it.
is_iodata(Data) when is_binary(Data) ->
    true;
is_iodata(Data) when is_list(Data) ->
    try iolist_size(Data) of
        _ -> true
    catch
        error:badarg -> false
    end;
is_iodata(_Data) ->
    false.

%% @doc Send data on a stream asynchronously.
%% This is faster than send_data/4 because it uses cast instead of call,
%% avoiding the round-trip latency. However, errors are silently dropped.
%% Use this for high-throughput scenarios where occasional dropped data is acceptable.
-spec send_data_async(pid(), non_neg_integer(), iodata(), boolean()) -> ok | {error, badarg}.
send_data_async(Conn, StreamId, Data, Fin) ->
    case is_boolean(Fin) andalso is_iodata(Data) of
        true -> gen_statem:cast(Conn, {send_data_async, StreamId, Data, Fin});
        false -> {error, badarg}
    end.

%% @private Receive credit for a stream: `auto' grants it as data is
%% delivered, `{manual, Consumed}' only as the reader returns it through
%% stream_consumed/3, Consumed being the offset it has already accounted
%% for. Used by quic_h3; bytes still on their way to the reader count as
%% not consumed.
-spec set_stream_flow_control(pid(), non_neg_integer(), auto | {manual, non_neg_integer()}) ->
    ok.
set_stream_flow_control(Conn, StreamId, Mode) ->
    gen_statem:cast(Conn, {set_stream_flow_control, StreamId, Mode}).

%% @private From now on a stream the peer opens starts as `{manual, 0}':
%% it keeps its initial window until its reader picks a mode with
%% set_stream_flow_control/3. Its bytes still earn connection credit as
%% delivered until then. Used by quic_h3.
-spec hold_peer_streams(pid()) -> ok.
hold_peer_streams(Conn) ->
    gen_statem:cast(Conn, hold_peer_streams).

%% @private The same. App is told of every stream the owner reads: the peer
%% gets no more streams while App is behind on its mailbox.
-spec hold_peer_streams(pid(), App :: pid()) -> ok.
hold_peer_streams(Conn, App) ->
    gen_statem:cast(Conn, {hold_peer_streams, App}).

%% @private End the hold a client asked for with the `hold_credit' option
%% and grant what waited. Under the hold nothing the peer sends earns it
%% credit: no MAX_DATA, no MAX_STREAMS, and no MAX_STREAM_DATA for an
%% `auto' stream. The option's value is the connection window advertised
%% in the handshake; `max_data' is granted at the release. A release
%% before the connection is up takes effect when it is. On a server it
%% tells the listener to keep the connection (quic_listener:admitted/2).
%% Used by quic_dist.
-spec release_credit(pid()) -> ok.
release_credit(Conn) ->
    gen_statem:cast(Conn, release_credit).

%% @private After a send_queue_full refusal: send the owner
%% `{quic, Conn, send_ready}' once, when the send queue is below half its
%% ceiling (at once if it already is). Used by quic_h3.
-spec notify_send_ready(pid()) -> ok.
notify_send_ready(Conn) ->
    gen_statem:cast(Conn, notify_send_ready).

%% @private Send the owner `{quic, Conn, fins_acked}' once, when the peer
%% has acknowledged every stream we ended (at once if it already has). A
%% stream we reset does not count. Used by quic_h3.
-spec notify_fins_acked(pid()) -> ok.
notify_fins_acked(Conn) ->
    gen_statem:cast(Conn, notify_fins_acked).

%% @private The reader of a manual stream has consumed up to Offset
%% (absolute, in stream bytes); credit may advance up to one window past it.
-spec stream_consumed(pid(), non_neg_integer(), non_neg_integer()) -> ok.
stream_consumed(Conn, StreamId, Offset) ->
    gen_statem:cast(Conn, {stream_consumed, StreamId, Offset}).

%% @private Public form of set_stream_flow_control/3, see quic.
-spec stream_flow_control(pid(), non_neg_integer(), auto | manual) ->
    ok | {error, unknown_stream | closed}.
stream_flow_control(Conn, StreamId, Mode) ->
    call(Conn, {stream_flow_control, StreamId, Mode}).

%% @private Return credit for Bytes the reader has processed, see quic.
-spec consume(pid(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, unknown_stream | closed}.
consume(Conn, StreamId, Bytes) ->
    call(Conn, {consume, StreamId, Bytes}).

%% @doc Open a new bidirectional stream.
-spec open_stream(pid()) -> {ok, non_neg_integer()} | {error, term()}.
open_stream(Conn) ->
    call(Conn, open_stream, 10000).

%% @doc Open a new unidirectional stream.
-spec open_unidirectional_stream(pid()) -> {ok, non_neg_integer()} | {error, term()}.
open_unidirectional_stream(Conn) ->
    call(Conn, open_unidirectional_stream).

%% @doc Close the connection.
-spec close(pid(), term()) -> ok.
close(Conn, Reason) ->
    gen_statem:cast(Conn, {close, Reason}).

%% @doc Close a specific stream.
-spec close_stream(pid(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, term()}.
close_stream(Conn, StreamId, ErrorCode) when ?IS_VARINT(ErrorCode) ->
    call(Conn, {close_stream, StreamId, ErrorCode});
close_stream(_Conn, _StreamId, _ErrorCode) ->
    {error, badarg}.

%% @doc Reset a stream.
-spec reset_stream(pid(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, term()}.
reset_stream(Conn, StreamId, ErrorCode) ->
    close_stream(Conn, StreamId, ErrorCode).

%% @doc Reset a stream with reliable delivery up to ReliableSize.
%% Data up to ReliableSize will be delivered before the reset takes effect.
%% Requires peer support via the reset_stream_at transport parameter.
-spec reset_stream_at(pid(), non_neg_integer(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, term()}.
reset_stream_at(Conn, StreamId, ErrorCode, ReliableSize) when
    ?IS_VARINT(ErrorCode), ?IS_VARINT(ReliableSize)
->
    call(Conn, {reset_stream_at, StreamId, ErrorCode, ReliableSize});
reset_stream_at(_Conn, _StreamId, _ErrorCode, _ReliableSize) ->
    {error, badarg}.

%% @doc See quic:set_stream_reliable_size/3.
-spec set_stream_reliable_size(pid(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, term()}.
set_stream_reliable_size(Conn, StreamId, Size) ->
    call(Conn, {set_stream_reliable_size, StreamId, Size}).

%% @doc See quic:notify_stream_acked/2.
-spec notify_stream_acked(pid(), non_neg_integer()) -> ok | {error, term()}.
notify_stream_acked(Conn, StreamId) ->
    call(Conn, {notify_stream_acked, StreamId}).

%% @doc Request peer to stop sending on a stream.
%% Sends a STOP_SENDING frame (RFC 9000 Section 19.5).
-spec stop_sending(pid(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, term()}.
stop_sending(Conn, StreamId, ErrorCode) when ?IS_VARINT(ErrorCode) ->
    call(Conn, {stop_sending, StreamId, ErrorCode});
stop_sending(_Conn, _StreamId, _ErrorCode) ->
    {error, badarg}.

%% @doc Handle a timeout event.
-spec handle_timeout(pid()) -> ok.
handle_timeout(Conn) ->
    gen_statem:cast(Conn, handle_timeout).

%% @doc Handle a timeout event with timestamp.
%% The NowMs parameter is currently unused as the connection
%% manages its own timing internally.
-spec handle_timeout(pid(), non_neg_integer()) -> non_neg_integer() | infinity.
handle_timeout(Conn, _NowMs) ->
    gen_statem:cast(Conn, handle_timeout),
    infinity.

%% @doc Process pending events (called when socket is ready).
-spec process(pid()) -> ok.
process(Conn) ->
    gen_statem:cast(Conn, process).

%% @doc Get current connection state (for debugging).
-spec get_state(pid()) -> {atom(), map()}.
get_state(Conn) ->
    gen_statem:call(Conn, get_state).

%% @doc Get remote address.
-spec peername(pid()) -> {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
peername(Conn) ->
    call(Conn, peername).

%% @doc Get local address.
-spec sockname(pid()) -> {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
sockname(Conn) ->
    call(Conn, sockname).

%% @doc Get peer certificate (DER-encoded).
-spec peercert(pid()) -> {ok, binary()} | {error, term()}.
peercert(Conn) ->
    call(Conn, peercert).

%% @doc Get the server name (SNI) the client sent.
-spec server_name(pid()) -> {ok, binary()} | {error, term()}.
server_name(Conn) ->
    call(Conn, server_name).

%% @doc Set new owner process (async).
-spec set_owner(pid(), pid()) -> ok | {error, badarg}.
set_owner(Conn, NewOwner) when is_pid(NewOwner) ->
    gen_statem:cast(Conn, {set_owner, NewOwner});
set_owner(_Conn, _NewOwner) ->
    {error, badarg}.

%% @doc Set new owner process (synchronous).
%% Use this when you need to ensure ownership is transferred before continuing.
%% A connection that is closing or gone refuses the swap with
%% `{error, closed}'; its owner has been sent `{quic, Conn, {closed, Reason}}'.
-spec set_owner_sync(pid(), pid()) -> ok | {error, term()}.
set_owner_sync(Conn, NewOwner) when is_pid(NewOwner) ->
    call(Conn, {set_owner, NewOwner});
set_owner_sync(_Conn, _NewOwner) ->
    {error, badarg}.

%% @private
%% Hand a live connection to NewOwner, run by its current owner. Held is
%% what the owner already took from its mailbox, oldest first. The
%% connection sends all of it to NewOwner before anything newer.
-spec hand_over(pid(), pid(), [{quic, pid(), term()}]) -> ok | {error, term()}.
hand_over(Conn, NewOwner, Held) when is_pid(NewOwner) ->
    case call(Conn, {hand_over, NewOwner}) of
        {hand_over, Tag} ->
            Conn ! {Tag, Held ++ owner_events(Conn)},
            ok;
        Other ->
            Other
    end;
hand_over(_Conn, _NewOwner, _Held) ->
    {error, badarg}.

owner_events(Conn) ->
    receive
        {quic, Conn, _} = Event -> [Event | owner_events(Conn)]
    after 0 ->
        []
    end.

%% @doc Send a datagram.
-spec send_datagram(pid(), iodata()) -> ok | {error, term()}.
send_datagram(Conn, Data) ->
    call(Conn, {send_datagram, Data}).

%% @doc Largest datagram payload send_datagram/2 accepts now.
%% Returns 0 if peer doesn't support datagrams.
-spec datagram_max_size(pid()) -> non_neg_integer() | {error, term()}.
datagram_max_size(Conn) ->
    call(Conn, datagram_max_size).

-spec datagram_stats(pid()) ->
    #{
        delivered := non_neg_integer(),
        dropped_recv := non_neg_integer(),
        sent := non_neg_integer(),
        dropped_send := non_neg_integer()
    }.
datagram_stats(Conn) ->
    gen_statem:call(Conn, datagram_stats).

%% @doc Set connection options.
-spec setopts(pid(), [{atom(), term()}]) -> ok | {error, term()}.
setopts(Conn, Opts) ->
    call(Conn, {setopts, Opts}).

%% @doc Get send queue status for backpressure decisions.
%% Returns information about the current send queue state including
%% whether the connection is congested and should apply backpressure.
-spec get_send_queue_info(pid()) -> {ok, quic:send_queue_info()} | {error, term()}.
get_send_queue_info(Conn) ->
    call(Conn, get_send_queue_info).

%% @doc Path metrics snapshot. See `quic:get_path_stats/1'.
-spec get_path_stats(pid()) -> {ok, quic:path_stats()} | {error, term()}.
get_path_stats(Conn) ->
    call(Conn, get_path_stats).

%% @doc Get connection statistics for liveness detection.
%% Returns packet counts that can be used by net_kernel for tick checking.
%% Any QUIC packet (ACK, PING, data) counts as proof of peer liveness.
-spec get_stats(pid()) -> {ok, map()} | {error, term()}.
get_stats(Conn) ->
    call(Conn, get_stats).

%% @doc Returns whether the connection has derived early keys (RFC 9001
%% §4.6). True when a session ticket was supplied at connect time and
%% send_client_hello/1 derived 0-RTT traffic keys; the H3 layer uses
%% this to choose between the fresh-handshake and 0-RTT bootstraps.
-spec has_early_keys(pid()) -> boolean().
has_early_keys(Conn) ->
    gen_statem:call(Conn, has_early_keys).

%% @doc Returns whether the server accepted early data, or `unknown'
%% if the handshake has not yet completed. Useful only after the
%% connection enters the connected state to confirm that 0-RTT was
%% actually used.
-spec early_data_accepted(pid()) -> boolean() | unknown.
early_data_accepted(Conn) ->
    gen_statem:call(Conn, early_data_accepted).

%% @doc Get peer's transport parameters.
%% Returns the transport parameters received from the peer during handshake.
%% Useful for verifying peer capabilities (e.g., WebTransport support).
-spec get_peer_transport_params(pid()) -> {ok, map()} | {error, term()}.
get_peer_transport_params(Conn) ->
    call(Conn, get_peer_transport_params).

%% @doc Send a PING frame (RFC 9000), useful for liveness checks. It waits
%% for the congestion window like any packet in flight.
%% The PING elicits an ACK from the peer, confirming the connection is alive.
-spec send_ping(pid()) -> ok | {error, term()}.
send_ping(Conn) ->
    call(Conn, send_ping).

%% @doc Get the current MTU for the connection.
%% Returns the effective MTU discovered via DPLPMTUD (RFC 8899).
-spec get_mtu(pid()) -> {ok, pos_integer()} | {error, term()}.
get_mtu(Conn) ->
    call(Conn, get_mtu).

%% @doc Initiate a key update (RFC 9001 Section 6).
%% This triggers a key update cycle, deriving new encryption keys.
%% Only valid when connection is in connected state.
%% Returns `{error, handshake_not_confirmed}' before the handshake is
%% confirmed, `{error, key_update_in_progress}' until the peer has
%% confirmed the previous update and `{error, key_update_too_soon}' for
%% three probe timeouts after that (Sections 6.1 and 6.5).
-spec key_update(pid()) -> ok | {error, term()}.
key_update(Conn) ->
    call(Conn, key_update).

%% @doc Initiate connection migration.
%% This triggers path validation by sending PATH_CHALLENGE on a new path.
%% Simulates network change by rebinding the socket.
-spec migrate(pid()) -> ok | {error, term()}.
migrate(Conn) ->
    call(Conn, migrate).

%% @doc Trigger connection migration with timeout option.
%% Simulates network change by rebinding the socket.
-spec migrate(pid(), timeout()) -> ok | {error, term()}.
migrate(Conn, Timeout) ->
    call(Conn, {migrate, #{}}, Timeout).

%% @doc Set stream priority (RFC 9218).
%% Urgency: 0-7 (lower = more urgent, default 3)
%% Incremental: boolean (data can be processed incrementally)
-spec set_stream_priority(pid(), non_neg_integer(), 0..7, boolean()) ->
    ok | {error, term()}.
set_stream_priority(Conn, StreamId, Urgency, Incremental) ->
    call(Conn, {set_stream_priority, StreamId, Urgency, Incremental}).

%% @doc Get stream priority (RFC 9218).
%% Returns {ok, {Urgency, Incremental}} or {error, not_found}.
-spec get_stream_priority(pid(), non_neg_integer()) ->
    {ok, {0..7, boolean()}} | {error, term()}.
get_stream_priority(Conn, StreamId) ->
    call(Conn, {get_stream_priority, StreamId}).

%% @doc Set the congestion control algorithm for a connection.
%% Algorithm: newreno | bbr | cubic
-spec set_congestion_control(pid(), quic_cc:cc_algorithm()) -> ok | {error, term()}.
set_congestion_control(Conn, Algorithm) ->
    call(Conn, {set_congestion_control, Algorithm}).

%% @doc Set a deadline for a stream.
%% TimeoutMs is milliseconds from now until expiry.
%% Options: action => reset | notify | both, error_code => non_neg_integer()
-spec set_stream_deadline(pid(), non_neg_integer(), pos_integer(), map()) ->
    ok | {error, term()}.
set_stream_deadline(Conn, StreamId, TimeoutMs, Opts) ->
    call(Conn, {set_stream_deadline, StreamId, TimeoutMs, Opts}).

%% @doc Cancel a stream deadline.
-spec cancel_stream_deadline(pid(), non_neg_integer()) -> ok | {error, term()}.
cancel_stream_deadline(Conn, StreamId) ->
    call(Conn, {cancel_stream_deadline, StreamId}).

%% @doc Get remaining time for a stream deadline.
-spec get_stream_deadline(pid(), non_neg_integer()) ->
    {ok, {non_neg_integer() | infinity, reset | notify | both}} | {error, term()}.
get_stream_deadline(Conn, StreamId) ->
    call(Conn, {get_stream_deadline, StreamId}).

%% A synchronous call to the connection. Once the process is gone the
%% caller gets `{error, closed}' instead of the exit gen_statem:call raises.
call(Conn, Request) ->
    call(Conn, Request, infinity).

call(Conn, Request, Timeout) ->
    try
        gen_statem:call(Conn, Request, Timeout)
    catch
        exit:{noproc, _} -> {error, closed};
        exit:{normal, _} -> {error, closed};
        exit:{shutdown, _} -> {error, closed};
        exit:{{shutdown, _}, _} -> {error, closed}
    end.

%%====================================================================
%% gen_statem callbacks
%%====================================================================

callback_mode() ->
    [state_functions, state_enter].

init([Host, Port, Opts, Owner, Socket]) ->
    process_flag(trap_exit, true),
    set_min_bin_vheap_size(Opts),

    %% Generate connection IDs
    SCID = generate_connection_id(),
    DCID = generate_connection_id(),

    %% Determine remote address (Happy Eyeballs / multi-address resolution is
    %% handled upstream in quic_happy; here Host is a single address or name).
    case resolve_address(Host, Port, maps:get(family, Opts, any)) of
        {error, ResolveErr} ->
            {error, {resolve_failed, ResolveErr}};
        {ok, RemoteAddr} ->
            %% Create or use provided socket with proper cleanup on failure
            %% Pass RemoteAddr to match address family (IPv4 vs IPv6)
            %% Extra socket opts allow binding to specific address (fix for #28)
            ExtraOpts = maps:get(extra_socket_opts, Opts, []),
            case open_client_socket(Socket, RemoteAddr, Opts, ExtraOpts) of
                {ok, Sock, LocalAddr, OwnsSocket} ->
                    try
                        init_client_state(
                            Host, Opts, Owner, SCID, DCID, RemoteAddr, Sock, LocalAddr
                        )
                    catch
                        Class:Reason:Stack ->
                            %% Clean up socket on initialization failure — pick the
                            %% right close based on the socket_backend option.
                            case OwnsSocket of
                                true -> close_raw_client_socket(Opts, Sock);
                                false -> ok
                            end,
                            %% Drop any stashed socket_state left by
                            %% open_client_socket_backend/2 (process dict)
                            %% so we don't leak it across retries.
                            _ = erase(client_socket_state),
                            erlang:raise(Class, Reason, Stack)
                    end;
                {error, Reason} ->
                    %% Not `stop': that exit reason would reach the linked
                    %% caller as an exit signal instead of a return value.
                    {error, Reason}
            end
    end;
%% Server-side initialization
init({server, Opts}) ->
    process_flag(trap_exit, true),
    set_min_bin_vheap_size(Opts),

    %% Extract required options
    Socket = maps:get(socket, Opts),
    RemoteAddr = maps:get(remote_addr, Opts),
    InitialDCID = maps:get(initial_dcid, Opts),
    SCID = maps:get(scid, Opts),
    %% Cert/key are optional: a `sni_callback' may supply them per
    %% handshake from the ClientHello server_name.
    Cert = maps:get(cert, Opts, undefined),
    CertChain = maps:get(cert_chain, Opts, []),
    PrivateKey = maps:get(private_key, Opts, undefined),
    SniCallback = maps:get(sni_callback, Opts, undefined),
    ALPNList = maps:get(alpn, Opts, [<<"h3">>]),
    Listener = maps:get(listener, Opts),
    %% Use client's QUIC version for key derivation (defaults to v1)
    Version = maps:get(version, Opts, ?QUIC_VERSION_1),
    SupportedVersions =
        case maps:get(versions, Opts, [Version]) of
            [] -> [Version];
            Vs -> Vs
        end,

    %% Generate initial keys using client's DCID and version
    InitialKeys = derive_initial_keys(InitialDCID, Version),

    %% Initialize packet number spaces
    PNSpace = #pn_space{
        next_pn = 0,
        largest_recv = undefined,
        recv_time = undefined,
        ack_ranges = [],
        ack_eliciting_in_flight = 0
    },

    %% Create connection reference (for internal use only)
    ConnRef = make_ref(),

    %% Initialize congestion control and loss detection
    %% Support configurable initial cwnd for distribution workloads
    CCOpts = build_cc_opts(Opts),
    CCState = quic_cc:new(CCOpts),
    LossState = quic_loss:new(),

    %% Get idle timeout for keep-alive calculation
    IdleTimeout = maps:get(idle_timeout, Opts, ?DEFAULT_MAX_IDLE_TIMEOUT),

    %% Query local address from socket (fix for #27).
    %% When the listener runs with socket_backend => socket, the handle
    %% is a `{'$socket', Ref}' from the OTP socket module and
    %% `inet:sockname/1' crashes with function_clause. Branch on the
    %% handle shape to use the right API.
    LocalAddr = query_local_addr(Socket),

    %% Server connections use the listener's shared socket for sending.
    %% This matches standard QUIC implementations (quic-go, quiche) where
    %% all connections share a single UDP socket, demultiplexed by
    %% Connection ID. We previously tried a separate send socket with
    %% reuseport for GSO batching, but on Linux this caused kernel packet
    %% distribution to starve the listener.
    %%
    %% Instead, each server connection now gets its own per-connection
    %% batch buffer via quic_socket:new_sender/2, which reuses (without
    %% owning) the listener's socket. This keeps the single-socket model
    %% intact while letting each connection's ACKs/data be coalesced and,
    %% on Linux with socket backend, use GSO via sendmsg. Gated on
    %% server_send_batching (default true) so operators can fall back to
    %% the direct gen_udp:send/4 path if needed.
    %% Build a per-connection sender even with batching off so sends
    %% dispatch on `#socket_state.backend'. On the socket listener,
    %% `#state.socket' is an OTP socket handle that `gen_udp:send/4'
    %% cannot accept.
    SocketState = build_server_socket_state(Socket, Opts),
    %% Sequence 0 is the handshake CID. It counts against the peer's
    %% active_connection_id_limit, so the pool has to hold it before we
    %% work out how many more to issue. Its reset token travels in our
    %% transport parameters, not in a NEW_CONNECTION_ID frame.
    {CIDPool, PreferredAddress} = server_preferred_address(
        Opts, quic_cid:new(SCID, default_server_cid_limit(Opts))
    ),

    %% Initialize state
    State = #state{
        cid_pool_state = CIDPool,
        % Will be set from ClientHello SCID
        dcid = <<>>,
        % Use client's QUIC version
        version = Version,
        socket = Socket,
        socket_state = SocketState,
        remote_addr = RemoteAddr,
        % Listener is the owner for now
        owner = Listener,
        owner_mon = maybe_monitor_owner(Opts, Listener, true),
        pn_app = PNSpace,
        max_data_local = maps:get(max_data, Opts, ?DEFAULT_INITIAL_MAX_DATA),
        max_data_remote = ?DEFAULT_INITIAL_MAX_DATA,
        fc_last_stream_update = undefined,
        fc_last_conn_update = undefined,
        % Server-initiated bidi: 1, 5, 9, ...
        next_stream_id_bidi = 1,
        % Server-initiated uni: 3, 7, 11, ...
        next_stream_id_uni = 3,
        max_streams_bidi_local = maps:get(max_streams_bidi, Opts, ?DEFAULT_MAX_STREAMS_BIDI),
        max_streams_bidi_remote = ?DEFAULT_MAX_STREAMS_BIDI,
        max_streams_uni_local = maps:get(max_streams_uni, Opts, ?DEFAULT_MAX_STREAMS_UNI),
        max_streams_uni_remote = ?DEFAULT_MAX_STREAMS_UNI,
        streams_credit_step = streams_credit_step(Opts),
        keep_alive_timer = undefined,
        last_activity = erlang:monotonic_time(millisecond),
        cc_state = CCState,
        loss_state = LossState,
        pmtu_state = init_pmtu_state(Opts),
        cfg = #conn_cfg{
            cc_opts = CCOpts,
            scid = SCID,
            %% Defaults to the Initial's DCID; the listener overrides it with
            %% the pre-Retry DCID (from the token) for a retried connection.
            original_dcid = maps:get(original_dcid, Opts, InitialDCID),
            role = server,
            supported_versions = SupportedVersions,
            %% send_socket is undefined - socket is in socket_state
            send_socket = undefined,
            local_addr = LocalAddr,
            conn_ref = ConnRef,
            %% Set when a CertificateRequest is sent: on `verify' or
            %% `require_client_cert' (quic_cert:requests_client_cert/1).
            verify = quic_cert:requests_client_cert(Opts),
            cacerts = maps:get(cacerts, Opts, undefined),
            require_client_cert = maps:get(require_client_cert, Opts, false),
            stream_reset_final_size = maps:get(stream_reset_final_size, Opts, false),
            notify_streams_available = maps:get(notify_streams_available, Opts, false),
            notify_peer_address = bool_opt(notify_peer_address, Opts),
            %% TLS 1.3 external PSK config (RFC 9846 §4.3.11). Either or
            %% both may be `undefined'; if both are undefined the server
            %% only accepts cert-authenticated handshakes.
            psk_config = #{
                psk_callback => maps:get(psk_callback, Opts, undefined),
                psks => maps:get(psks, Opts, undefined)
            },
            %% Accept every group the crypto layer supports: a preference
            %% list holding only x25519 forced a HelloRetryRequest round
            %% trip on any client whose key_share leads with another group
            %% (picoquic shares P-256 first).
            tls_groups = maps:get(groups, Opts, [x25519, secp256r1, secp384r1]),
            tls_sig_algs = maps:get(signature_algs, Opts, undefined),
            alpn_list = normalize_alpn_list(ALPNList),
            max_stream_data_bidi_local = maps:get(
                max_stream_data_bidi_local, Opts, ?DEFAULT_INITIAL_MAX_STREAM_DATA
            ),
            max_stream_data_bidi_remote = maps:get(
                max_stream_data_bidi_remote, Opts, ?DEFAULT_INITIAL_MAX_STREAM_DATA
            ),
            max_stream_data_uni = maps:get(
                max_stream_data_uni, Opts, ?DEFAULT_INITIAL_MAX_STREAM_DATA
            ),
            fc_max_receive_window = maps:get(max_receive_window, Opts, ?DEFAULT_MAX_RECEIVE_WINDOW),
            max_owner_queue = maps:get(max_owner_queue, Opts, ?DEFAULT_MAX_OWNER_QUEUE),
            ack_packet_tolerance = maps:get(ack_packet_tolerance, Opts, ?ACK_PACKET_TOLERANCE),
            burst_budget = maps:get(max_burst_packets, Opts, ?DEFAULT_MAX_BURST_PACKETS),
            delivery_coalescing = bool_opt(delivery_coalescing, Opts),
            cipher_preference = maps:get(ciphers, Opts, default_cipher_preference()),
            max_udp_payload_size_local = maps:get(max_udp_payload_size, Opts, undefined),
            max_datagram_frame_size_local = maps:get(max_datagram_frame_size, Opts, 0),
            datagram_recv_queue_len = maps:get(datagram_recv_queue_len, Opts, infinity),
            spin_bit_enabled = spin_bit_enabled(Opts),
            stateless_reset_secret = maps:get(reset_secret, Opts, undefined),
            retry_scid_for_tp = maps:get(retry_scid, Opts, undefined),
            reset_stream_at_enabled = maps:get(reset_stream_at, Opts, false),
            idle_timeout = IdleTimeout,
            keep_alive_interval = calculate_keep_alive_interval(Opts),
            disconnect_timeout = disconnect_timeout_opt(Opts),
            listener = Listener,
            ticket_table = maps:get(ticket_table, Opts, undefined),
            sni_callback = SniCallback,
            alpn_handler = maps:get(alpn_handler, Opts, undefined),
            server_preferred_address = PreferredAddress,
            cid_config = maps:get(cid_config, Opts, undefined),
            congestion_threshold = maps:get(congestion_threshold, Opts, 2),
            pacing_enabled = maps:get(pacing_enabled, Opts, true),
            pmtu_raise_interval = maps:get(pmtu_raise_interval, Opts, ?PMTU_DEFAULT_RAISE_INTERVAL),
            qlog_ctx = quic_qlog:new(Opts, InitialDCID, server)
        },
        hs = #hs{
            initial_keys = InitialKeys,
            tls_state = ?TLS_AWAITING_CLIENT_HELLO,
            pn_initial = PNSpace,
            pn_handshake = PNSpace,
            address_validated = maps:get(address_validated, Opts, false),
            server_cert = Cert,
            server_cert_chain = CertChain,
            server_private_key = PrivateKey
        }
    },

    %% Emit qlog connection_started event
    quic_qlog:connection_started((State#state.cfg)#conn_cfg.qlog_ctx),

    case PreferredAddress of
        #preferred_address{cid = PreferredCID} -> maybe_register_cid(PreferredCID, State);
        undefined -> ok
    end,

    %% RFC 9000 §10.1: arm the idle timer once; it re-arms itself lazily
    %% from last_activity (the keep-alive timer is armed on entering the
    %% connected state).
    State1 = set_idle_timer(State),
    {ok, idle, State1, [handshake_deadline_action(State1)]}.

%% Build congestion control options from connection options.
%% Supports:
%%   - cc_algorithm: Congestion control algorithm (newreno | bbr | cubic, default: newreno)
%%   - initial_window: Initial congestion window in bytes (default: RFC 9002 formula)
%%                     Higher values improve bulk transfer throughput.
%%                     Recommended for distribution: 65536 (64KB) or higher.
%%   - minimum_window: Lower bound for cwnd after congestion events.
%%                     Defaults to RFC 9002 (2 * max_datagram_size).
%%   - min_recovery_duration: Minimum time in recovery before exit (ms, default: 100)
%%                            Prevents rapid cwnd oscillations on low-latency networks.
%%                            0 ends recovery as RFC 9002 Section 7.3.2 does.
build_cc_opts(Opts) ->
    CCOpts = #{},
    CCOpts1 = maybe_add_cc_opt(initial_window, Opts, CCOpts),
    CCOpts2 = maybe_add_cc_opt(minimum_window, Opts, CCOpts1),
    CCOpts3 =
        case Opts of
            #{min_recovery_duration := 0} -> CCOpts2#{min_recovery_duration => 0};
            _ -> maybe_add_cc_opt(min_recovery_duration, Opts, CCOpts2)
        end,
    %% Pass max_udp_payload_size as max_datagram_size to CC
    CCOpts4 =
        case maps:find(max_udp_payload_size, Opts) of
            {ok, Size} -> maps:put(max_datagram_size, Size, CCOpts3);
            error -> CCOpts3
        end,
    %% Add algorithm selection (default: newreno)
    case maps:find(cc_algorithm, Opts) of
        {ok, Algo} when Algo =:= newreno; Algo =:= bbr; Algo =:= cubic ->
            CCOpts4#{algorithm => Algo};
        _ ->
            CCOpts4
    end.

maybe_add_cc_opt(Key, Opts, CCOpts) ->
    case maps:find(Key, Opts) of
        {ok, V} when is_integer(V), V > 0 -> CCOpts#{Key => V};
        _ -> CCOpts
    end.

%% Initialize PMTU discovery state from options.
%% Options:
%%   - pmtu_enabled: Enable PMTU discovery (default: true)
%%   - pmtu_max_mtu: Maximum MTU to probe (default: 1500)
init_pmtu_state(Opts) ->
    PMTUOpts = #{
        pmtu_enabled => maps:get(pmtu_enabled, Opts, true),
        pmtu_max_mtu => maps:get(pmtu_max_mtu, Opts, 1500)
    },
    quic_pmtu:new(PMTUOpts).

%% RFC 9000 Section 18.2 sets 2 as the minimum. A server advertising a
%% preferred address may see a client probe from several ports while
%% holding up to ?MAX_PROBED_PATHS probed paths alongside the current and
%% migrating paths, so allow ?MAX_PROBED_PATHS + 2 (6) peer CIDs by default
%% unless the caller set active_connection_id_limit explicitly.
default_server_cid_limit(#{active_connection_id_limit := Limit}) ->
    Limit;
default_server_cid_limit(#{preferred_ipv4 := V4}) when V4 =/= undefined ->
    ?MAX_PROBED_PATHS + 2;
default_server_cid_limit(#{preferred_ipv6 := V6}) when V6 =/= undefined ->
    ?MAX_PROBED_PATHS + 2;
default_server_cid_limit(_Opts) ->
    2.

%% The preferred_address transport parameter from the listener options
%% (RFC 9000 Section 9.6). Its CID is sequence 1 (Section 5.1.1), so it is
%% issued from the pool like any other: NEW_CONNECTION_ID continues at 2,
%% a RETIRE_CONNECTION_ID for it finds it, and its reset token comes from
%% the same secret.
server_preferred_address(Opts, Pool) ->
    case {maps:get(preferred_ipv4, Opts, undefined), maps:get(preferred_ipv6, Opts, undefined)} of
        {undefined, undefined} ->
            {Pool, undefined};
        {IPv4, IPv6} ->
            CID = generate_connection_id(maps:get(cid_config, Opts, undefined)),
            {Pool1, 1, Token} = quic_cid:issue_cid(
                Pool, CID, maps:get(reset_secret, Opts, undefined)
            ),
            {IPv4Addr, IPv4Port} = preferred_endpoint(IPv4),
            {IPv6Addr, IPv6Port} = preferred_endpoint(IPv6),
            {Pool1, #preferred_address{
                ipv4_addr = IPv4Addr,
                ipv4_port = IPv4Port,
                ipv6_addr = IPv6Addr,
                ipv6_port = IPv6Port,
                cid = CID,
                stateless_reset_token = Token
            }}
    end.

preferred_endpoint({Addr, Port}) -> {Addr, Port};
preferred_endpoint(undefined) -> {undefined, undefined}.

%% Helper to open or use provided socket for client
%% Match address family based on the remote address
%% Opts is the full options map, ExtraOpts allows socket options like {ip, Address}
open_client_socket(undefined, {IP, _Port} = RemoteAddr, Opts, ExtraOpts) ->
    case maps:get(socket_backend, Opts, gen_udp) of
        socket ->
            open_client_socket_backend(RemoteAddr, Opts);
        adapter ->
            open_client_socket_adapter(Opts);
        _ ->
            open_client_socket_genudp(IP, Opts, ExtraOpts)
    end;
open_client_socket(S, _RemoteAddr, _Opts, _ExtraOpts) ->
    %% Pre-opened socket provided, ignore extra opts
    case inet:sockname(S) of
        {ok, LA} -> {ok, S, LA, false};
        {error, Reason} -> {error, Reason}
    end.

build_server_socket_state(Socket, Opts) ->
    BatchOpts =
        case maps:get(server_send_batching, Opts, true) of
            true -> maps:get(batching, Opts, #{});
            false -> #{enabled => false}
        end,
    SenderOpts = #{
        backend => maps:get(listener_socket_backend, Opts, gen_udp),
        gso_supported => maps:get(listener_gso_supported, Opts, false),
        batching => BatchOpts,
        sender_pid => maps:get(send_sender, Opts, undefined),
        gso_counter => maps:get(send_gso_counter, Opts, undefined),
        source => maps:get(send_source, Opts, [])
    },
    case quic_socket:new_sender(Socket, SenderOpts) of
        {ok, S} -> S;
        {error, _} -> undefined
    end.

open_client_socket_genudp(IP, Opts, ExtraOpts) ->
    AddrFamily = address_family(IP),
    RecBuf = maps:get(recbuf, Opts, ?DEFAULT_UDP_RECBUF),
    SndBuf = maps:get(sndbuf, Opts, ?DEFAULT_UDP_SNDBUF),
    BaseOpts = [
        binary,
        AddrFamily,
        {active, false},
        {recbuf, RecBuf},
        {sndbuf, SndBuf}
        | quic_socket:dont_fragment_opts(AddrFamily)
    ],
    case gen_udp:open(0, BaseOpts ++ ExtraOpts) of
        {ok, S} ->
            case inet:sockname(S) of
                {ok, LA} ->
                    {ok, S, LA, true};
                {error, Reason} ->
                    gen_udp:close(S),
                    {error, Reason}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% Opt-in socket-backend path. Uses `quic_socket:open_for_send/2' so
%% the connection gets an OTP socket with GSO available per-message via
%% cmsg on uniform batches. The wrapping `#socket_state{}' is stashed
%% in the process dictionary for `init_client_state/8' to adopt without
%% widening the tuple shape returned by `open_client_socket/4'.
%% Caller-supplied datagram adapter. The connection delegates outbound
%% sends to `send_fun' inside the adapter map; inbound packets must be
%% delivered to the connection owner as `{udp, Socket, IP, Port, Data}'
%% by the caller's recv loop, where `Socket' is the reference returned
%% in the socket_state. Stash the socket_state via the process dict so
%% `init_client_state/8' adopts it without changing return shapes.
open_client_socket_adapter(Opts) ->
    AdapterOpts = maps:get(socket_adapter, Opts, undefined),
    case AdapterOpts of
        undefined ->
            {error, missing_socket_adapter};
        _ when is_map(AdapterOpts) ->
            case quic_socket:open_adapter(AdapterOpts) of
                {ok, SocketState} ->
                    {ok, LA} = quic_socket:sockname(SocketState),
                    put(client_socket_state, SocketState),
                    {ok, quic_socket:get_socket(SocketState), LA, true};
                {error, _} = Err ->
                    Err
            end;
        _ ->
            {error, badarg_socket_adapter}
    end.

open_client_socket_backend({IP, _Port}, Opts) ->
    OpenOpts = Opts#{backend => socket},
    case quic_socket:open_for_send(IP, OpenOpts) of
        {ok, SocketState} ->
            case quic_socket:sockname(SocketState) of
                {ok, LA} ->
                    put(client_socket_state, SocketState),
                    {ok, quic_socket:get_socket(SocketState), LA, true};
                {error, Reason} ->
                    quic_socket:close(SocketState),
                    {error, Reason}
            end;
        {error, _} = Error ->
            Error
    end.

%% Determine address family from IP tuple
address_family(IP) when tuple_size(IP) =:= 4 -> inet;
address_family(IP) when tuple_size(IP) =:= 8 -> inet6.

%% `monitor_owner' defaults to false for client connections, which are
%% linked to their caller unless supervised, and to true for accepted
%% connections, whose handler is neither linked to nor supervised by us.
%% An explicit false is kept apart from the client default, because only
%% the default stops holding once the connection changes hands.
maybe_monitor_owner(Opts, Owner, Default) ->
    case maps:find(monitor_owner, Opts) of
        {ok, true} -> erlang:monitor(process, Owner);
        {ok, false} -> opted_out;
        error when Default -> erlang:monitor(process, Owner);
        error -> linked_parent()
    end.

%% The caller that started a client connection is linked to it, which is
%% how the connection follows it down. Remember which process that is, so
%% a handoff to another owner knows which link to drop. proc_lib puts the
%% parent at the head of '$ancestors' before init runs.
linked_parent() ->
    case get('$ancestors') of
        [Parent | _] when is_pid(Parent) -> {linked, Parent};
        _ -> undefined
    end.

%% Swap the owner, re-pointing the owner monitor when one exists.
reown(#state{owner_mon = opted_out} = State, NewOwner) ->
    State#state{owner = NewOwner};
reown(#state{owner_mon = {linked, Parent}} = State, Parent) ->
    %% Back with the caller it is linked to, which still covers it.
    State#state{owner = Parent};
reown(#state{owner_mon = {linked, Parent}} = State, NewOwner) ->
    %% The caller handed it on. From here the connection follows the new
    %% owner, which has no link to it, so it is monitored: otherwise its
    %% death leaves the connection up and answering the peer with nobody
    %% behind it. And the caller's link goes, or the connection's exit
    %% when the new owner dies would take the caller down with it.
    true = unlink(Parent),
    State#state{owner = NewOwner, owner_mon = erlang:monitor(process, NewOwner)};
reown(#state{owner_mon = undefined} = State, NewOwner) ->
    State#state{owner = NewOwner};
reown(#state{owner_mon = OldMon} = State, NewOwner) ->
    _ = erlang:demonitor(OldMon, [flush]),
    State#state{owner = NewOwner, owner_mon = erlang:monitor(process, NewOwner)}.

%% hand_over/3 on the connection side. Nothing is sent while the old owner
%% collects its events, so NewOwner gets them ahead of anything newer.
hand_over_owner({Caller, _} = From, NewOwner, Connected, #state{owner = Caller} = State0) when
    NewOwner =/= Caller
->
    State = reown(State0, NewOwner),
    Tag = erlang:monitor(process, Caller),
    gen_statem:reply(From, {hand_over, Tag}),
    announce_connected(Connected, NewOwner),
    receive
        {Tag, Events} ->
            erlang:demonitor(Tag, [flush]),
            _ = [NewOwner ! Event || Event <- Events, not is_connected_event(Event)],
            {keep_state, State};
        {'DOWN', Tag, process, Caller, _} ->
            {keep_state, State}
    after ?HAND_OVER_TIMEOUT ->
        erlang:demonitor(Tag, [flush]),
        {keep_state, State, [{next_event, cast, {close, hand_over_timeout}}]}
    end;
hand_over_owner(From, NewOwner, Connected, State) ->
    announce_connected(Connected, NewOwner),
    {keep_state, reown(State, NewOwner), [{reply, From, ok}]}.

announce_connected(none, _NewOwner) ->
    ok;
announce_connected(Connected, NewOwner) ->
    NewOwner ! {quic, self(), Connected},
    ok.

is_connected_event({quic, _, {connected, _}}) -> true;
is_connected_event(_) -> false.

%% Continue client initialization after socket is ready
init_client_state(Host, Opts, Owner, SCID, DCID, RemoteAddr, Sock, LocalAddr) ->
    %% The version decides the Initial salt, so it has to be settled before
    %% any key is derived. This was fixed at v1, which left the `version'
    %% option with nothing to do: both the salt and the version in our own
    %% Initial stayed v1 however the connection was configured.
    Version = maps:get(version, Opts, ?QUIC_VERSION_1),
    %% Versions we would also accept (RFC 9368); the connection itself
    %% starts at `version'.
    SupportedVersions =
        case maps:get(versions, Opts, [Version]) of
            [] -> [Version];
            Vs -> Vs
        end,
    InitialKeys = derive_initial_keys(DCID, Version),

    %% Initialize packet number spaces
    PNSpace = #pn_space{
        next_pn = 0,
        largest_recv = undefined,
        recv_time = undefined,
        ack_ranges = [],
        ack_eliciting_in_flight = 0
    },

    %% Create connection reference (for internal use only)
    ConnRef = make_ref(),

    ServerName = client_server_name(Host, Opts),

    %% Get ALPN list
    AlpnOpt = maps:get(alpn, Opts, [<<"h3">>]),
    AlpnList = normalize_alpn_list(AlpnOpt),

    %% Initialize congestion control and loss detection
    %% Support configurable initial cwnd for distribution workloads
    CCOpts = build_cc_opts(Opts),
    CCState = quic_cc:new(CCOpts),
    LossState = quic_loss:new(),

    %% A ticket is offered only to the server, ALPN and hash it was
    %% issued for (RFC 9846 Section 4.7.1), and only under the
    %% verification it was issued under.
    Ciphers = maps:get(ciphers, Opts, default_cipher_preference()),
    SessionTicket = ticket_for_ciphers(
        offered_ticket(
            ticket_for_trust(
                upgrade_ticket(maps:get(session_ticket, Opts, undefined)), ticket_trust(Opts)
            ),
            ServerName,
            AlpnList,
            Ciphers
        ),
        Ciphers
    ),

    %% Extract external PSK (RFC 9846 §4.3.11). Mutually exclusive
    %% with session_ticket; validated when ClientHello is built.
    ExternalPsk = maps:get(external_psk, Opts, undefined),

    %% Get idle timeout for keep-alive calculation
    IdleTimeoutClient = maps:get(idle_timeout, Opts, ?DEFAULT_MAX_IDLE_TIMEOUT),

    %% Initialize socket_state for batching (client connections only).
    %% On the opt-in `socket_backend => socket' path, `open_client_socket'
    %% already built a `#socket_state{}' with `backend = socket' and
    %% stashed it via the process dictionary — adopt it here so we don't
    %% wrap the raw handle twice. Otherwise (gen_udp default), wrap for
    %% batching unless the caller explicitly disabled it.
    ClientSocketBackend = maps:get(socket_backend, Opts, gen_udp),
    SocketState =
        case erase(client_socket_state) of
            undefined ->
                case maps:get(batching, Opts, #{}) of
                    #{enabled := false} ->
                        undefined;
                    BatchOpts ->
                        {ok, SS} = quic_socket:wrap(Sock, #{batching => BatchOpts}),
                        SS
                end;
            StashedSS ->
                StashedSS
        end,
    %% Socket-backend clients get a dedicated receiver process that
    %% forwards `{udp, Owner, IP, Port, Data}' messages to this
    %% connection — the `socket' NIF has no `{active, N}' mode.
    ClientReceiver =
        case ClientSocketBackend of
            socket when SocketState =/= undefined ->
                {ok, RPid} = quic_socket:start_client_receiver(
                    SocketState,
                    self(),
                    quic_socket:recv_queue_max(
                        maps:get(max_data, Opts, ?DEFAULT_INITIAL_MAX_DATA)
                    )
                ),
                RPid;
            _ ->
                undefined
        end,

    %% If we've previously received a NEW_TOKEN from this endpoint,
    %% reuse it in the Initial so the server can skip retry-based
    %% address validation (RFC 9000 §8.1.3).
    InitialRetryToken =
        case quic_token_cache:take(RemoteAddr) of
            {ok, CachedToken} -> CachedToken;
            empty -> <<>>
        end,

    {MaxDataLocal, CreditHold} = held_window(Opts),

    %% Initialize state
    State = #state{
        %% Sequence 0 is the handshake CID; see the server init path.
        cid_pool_state = quic_cid:new(SCID, maps:get(active_connection_id_limit, Opts, 2)),
        dcid = DCID,
        version = Version,
        socket = Sock,
        socket_state = SocketState,
        client_receiver = ClientReceiver,
        remote_addr = RemoteAddr,
        owner = Owner,
        %% Only supervised connections (started by quic_conn_sup) monitor their
        %% owner; caller-linked connections rely on the link instead, so they do
        %% not stop a different owner's death from propagating through the link.
        owner_mon = maybe_monitor_owner(Opts, Owner, false),
        pn_app = PNSpace,
        max_data_local = MaxDataLocal,
        credit_hold = CreditHold,
        max_data_remote = ?DEFAULT_INITIAL_MAX_DATA,
        fc_last_stream_update = undefined,
        fc_last_conn_update = undefined,
        % Client-initiated bidi: 0, 4, 8, ...
        next_stream_id_bidi = 0,
        % Client-initiated uni: 2, 6, 10, ...
        next_stream_id_uni = 2,
        max_streams_bidi_local = maps:get(max_streams_bidi, Opts, ?DEFAULT_MAX_STREAMS_BIDI),
        max_streams_bidi_remote = ?DEFAULT_MAX_STREAMS_BIDI,
        max_streams_uni_local = maps:get(max_streams_uni, Opts, ?DEFAULT_MAX_STREAMS_UNI),
        max_streams_uni_remote = ?DEFAULT_MAX_STREAMS_UNI,
        streams_credit_step = streams_credit_step(Opts),
        keep_alive_timer = undefined,
        last_activity = erlang:monotonic_time(millisecond),
        cc_state = CCState,
        loss_state = LossState,
        pmtu_state = init_pmtu_state(Opts),
        cfg = #conn_cfg{
            cc_opts = CCOpts,
            scid = SCID,
            original_dcid = DCID,
            role = client,
            supported_versions = SupportedVersions,
            client_socket_backend = ClientSocketBackend,
            local_addr = LocalAddr,
            conn_ref = ConnRef,
            verify = normalize_verify(maps:get(verify, Opts, true)),
            cacerts = maps:get(cacerts, Opts, undefined),
            stream_reset_final_size = maps:get(stream_reset_final_size, Opts, false),
            notify_streams_available = maps:get(notify_streams_available, Opts, false),
            notify_peer_address = bool_opt(notify_peer_address, Opts),
            client_cert = maps:get(cert, Opts, undefined),
            client_cert_chain = maps:get(cert_chain, Opts, []),
            client_private_key = maps:get(key, Opts, undefined),
            tls_groups = maps:get(groups, Opts, [x25519]),
            tls_sig_algs = maps:get(signature_algs, Opts, undefined),
            alpn_list = AlpnList,
            max_stream_data_bidi_local = maps:get(
                max_stream_data_bidi_local, Opts, ?DEFAULT_INITIAL_MAX_STREAM_DATA
            ),
            max_stream_data_bidi_remote = maps:get(
                max_stream_data_bidi_remote, Opts, ?DEFAULT_INITIAL_MAX_STREAM_DATA
            ),
            max_stream_data_uni = maps:get(
                max_stream_data_uni, Opts, ?DEFAULT_INITIAL_MAX_STREAM_DATA
            ),
            fc_max_receive_window = maps:get(max_receive_window, Opts, ?DEFAULT_MAX_RECEIVE_WINDOW),
            max_owner_queue = maps:get(max_owner_queue, Opts, ?DEFAULT_MAX_OWNER_QUEUE),
            ack_packet_tolerance = maps:get(ack_packet_tolerance, Opts, ?ACK_PACKET_TOLERANCE),
            burst_budget = maps:get(max_burst_packets, Opts, ?DEFAULT_MAX_BURST_PACKETS),
            delivery_coalescing = bool_opt(delivery_coalescing, Opts),
            cipher_preference = maps:get(ciphers, Opts, default_cipher_preference()),
            max_udp_payload_size_local = maps:get(max_udp_payload_size, Opts, undefined),
            max_datagram_frame_size_local = maps:get(max_datagram_frame_size, Opts, 0),
            datagram_recv_queue_len = maps:get(datagram_recv_queue_len, Opts, infinity),
            spin_bit_enabled = spin_bit_enabled(Opts),
            stateless_reset_secret = maps:get(reset_secret, Opts, undefined),
            reset_stream_at_enabled = maps:get(reset_stream_at, Opts, false),
            idle_timeout = IdleTimeoutClient,
            keep_alive_interval = calculate_keep_alive_interval(Opts),
            disconnect_timeout = disconnect_timeout_opt(Opts),
            %% TLS 1.3 external PSK (RFC 9846 §4.3.11), mutually exclusive
            %% with session_ticket; conflict raised by build_client_hello/1.
            external_psk = ExternalPsk,
            congestion_threshold = maps:get(congestion_threshold, Opts, 2),
            pacing_enabled = maps:get(pacing_enabled, Opts, true),
            active_n = maps:get(active_n, Opts, 100),
            pmtu_raise_interval = maps:get(pmtu_raise_interval, Opts, ?PMTU_DEFAULT_RAISE_INTERVAL),
            qlog_ctx = quic_qlog:new(Opts, DCID, client)
        },
        hs = #hs{
            server_name = ServerName,
            initial_keys = InitialKeys,
            retry_token = InitialRetryToken,
            tls_state = ?TLS_AWAITING_SERVER_HELLO,
            tls_group = hd(maps:get(groups, Opts, [x25519])),
            pn_initial = PNSpace,
            pn_handshake = PNSpace,
            %% Store session ticket for resumption
            ticket_store =
                case SessionTicket of
                    undefined -> quic_ticket:new_store();
                    Ticket -> quic_ticket:store_ticket(ServerName, Ticket, quic_ticket:new_store())
                end
        }
    },

    %% Emit qlog connection_started event
    quic_qlog:connection_started((State#state.cfg)#conn_cfg.qlog_ctx),

    %% RFC 9000 §10.1: arm the idle timer once; it re-arms itself lazily
    %% from last_activity (the keep-alive timer is armed on entering the
    %% connected state).
    State1 = set_idle_timer(State),
    {ok, idle, State1, [handshake_deadline_action(State1)]}.

terminate(
    Reason,
    StateName,
    #state{
        socket_state = SocketState,
        pto_timer = PtoTimer,
        idle_timer = IdleTimer,
        keep_alive_timer = KeepAliveTimer,
        pacing_timer = PacingTimer,
        ack_timer = AckTimer,
        early_keys_discard_timer = EarlyKeysDiscardTimer,
        prev_keys_retire_timer = PrevKeysRetireTimer,
        cfg = #conn_cfg{
            send_socket = SendSocket,
            role = Role,
            qlog_ctx = QlogCtx
        }
    } = State
) ->
    %% If we're not already draining/closed, try to send CONNECTION_CLOSE.
    %% No owner notification here - either already notified (draining) or
    %% owner is dead. The send batches the close packet into an updated
    %% socket_state; that updated state must be the one flushed below, or
    %% the close never reaches the wire and the peer holds a phantom
    %% connection until its idle timeout (an owner death then looks like a
    %% host that stays connected for up to a minute).
    FlushSocketState =
        case StateName of
            draining ->
                SocketState;
            closed ->
                SocketState;
            _ ->
                try
                    %% Use close_reason from state if set, otherwise use terminate reason
                    CloseReason =
                        case State#state.close_reason of
                            undefined -> Reason;
                            R -> R
                        end,
                    CloseState = send_connection_close(CloseReason, State),
                    CloseState#state.socket_state
                catch
                    _:_ -> SocketState
                end
        end,
    %% Flush any batched packets before closing and close owned sockets
    case FlushSocketState of
        undefined ->
            ok;
        _ ->
            try
                _ = quic_socket:flush(FlushSocketState),
                %% Close socket_state (respects owns_socket flag)
                _ = quic_socket:close(FlushSocketState)
            catch
                _:_ -> ok
            end
    end,
    %% Cancel any active timers
    cancel_timer(PtoTimer),
    cancel_timer(IdleTimer),
    cancel_timer(KeepAliveTimer),
    cancel_timer(PacingTimer),
    cancel_timer(AckTimer),
    cancel_timer(EarlyKeysDiscardTimer),
    cancel_timer(PrevKeysRetireTimer),
    %% Close dedicated send socket for server connections (SO_REUSEPORT socket)
    case SendSocket of
        undefined -> ok;
        _ -> gen_udp:close(SendSocket)
    end,
    %% Only close socket for client connections (clients own their socket).
    %% Server connections share the listener's socket and must not close it.
    %% `close_client_socket/1' handles both the gen_udp and socket
    %% backends (the OTP socket was already closed above via
    %% `quic_socket:close(SocketState)'; the receiver process is stopped
    %% here).
    case Role of
        client -> close_client_socket(State);
        _ -> ok
    end,
    %% Close QLOG trace file
    quic_qlog:close(QlogCtx),
    ok.

code_change(_OldVsn, StateName, State, _Extra) ->
    {ok, StateName, State}.

%% Crash reports and sys:get_status/1 show no key, secret or PSK.
-spec format_status(gen_statem:format_status()) -> gen_statem:format_status().
format_status(Status) ->
    quic_redact:status(
        maps:map(fun redact_status_data/2, Status), [data, queue, postponed, log]
    ).

redact_status_data(data, #state{cfg = Cfg, hs = Hs} = State) ->
    %% The packet being built can hold a reset token, already encoded.
    State1 = quic_redact:fields(State, [#state.pend_payload]),
    State1#state{
        cfg = quic_redact:fields(Cfg, [
            #conn_cfg.stateless_reset_secret,
            #conn_cfg.client_private_key,
            #conn_cfg.external_psk,
            #conn_cfg.psk_config,
            #conn_cfg.sni_callback
        ]),
        hs = quic_redact:fields(setelement(#hs.early_keys, Hs, early_keys(Hs#hs.early_keys)), [
            #hs.tls_private_key,
            #hs.handshake_secret,
            #hs.master_secret,
            #hs.server_hs_secret,
            #hs.client_hs_secret,
            #hs.server_private_key,
            #hs.resumption_secret,
            #hs.selected_psk
        ])
    };
redact_status_data(_Key, Value) ->
    Value.

early_keys({Keys, EarlySecret}) -> {Keys, quic_redact:value(EarlySecret)};
early_keys(EarlyKeys) -> EarlyKeys.

%%====================================================================
%% State Functions
%%====================================================================

%% ----- IDLE STATE -----

idle(enter, _OldState, #state{cfg = #conn_cfg{role = client}} = State) ->
    %% Client: Start the handshake by sending Initial packet with ClientHello
    {keep_state, send_client_hello(State)};
idle(enter, _OldState, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% Server: Wait for Initial packet with ClientHello
    {keep_state, State};
idle({call, From}, get_ref, #state{cfg = #conn_cfg{conn_ref = Ref}} = State) ->
    {keep_state, State, [{reply, From, Ref}]};
idle({call, From}, get_state, State) ->
    {keep_state, State, [{reply, From, {idle, state_to_map(State)}}]};
idle({call, From}, peername, #state{remote_addr = Addr} = State) ->
    {keep_state, State, [{reply, From, {ok, Addr}}]};
idle({call, From}, sockname, State) ->
    {keep_state, State, [{reply, From, {ok, current_sockname(State)}}]};
idle({call, From}, {set_owner, NewOwner}, State) ->
    {keep_state, reown(State, NewOwner), [{reply, From, ok}]};
idle({call, From}, {hand_over, NewOwner}, State) ->
    hand_over_owner(From, NewOwner, none, State);
idle(cast, {set_owner, NewOwner}, State) ->
    {keep_state, reown(State, NewOwner)};
%% 0-RTT: Allow opening streams in idle state if early keys are available
idle({call, From}, open_stream, #state{hs = #hs{early_keys = undefined}} = State) ->
    {keep_state, State, [{reply, From, {error, not_connected}}]};
idle({call, From}, open_stream, #state{hs = #hs{early_keys = _EarlyKeys}} = State) ->
    case do_open_stream(State) of
        {ok, StreamId, NewState} ->
            {keep_state, NewState, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, mark_streams_blocked(bidi, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% 0-RTT: HTTP/3 opens its control and QPACK unidirectional streams as early
%% data, so the idle state must allow opening uni streams once early keys are
%% present (mirrors open_stream above).
idle({call, From}, open_unidirectional_stream, #state{hs = #hs{early_keys = undefined}} = State) ->
    {keep_state, State, [{reply, From, {error, not_connected}}]};
idle({call, From}, open_unidirectional_stream, #state{hs = #hs{early_keys = _EarlyKeys}} = State) ->
    case do_open_unidirectional_stream(State) of
        {ok, StreamId, NewState} ->
            {keep_state, NewState, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, mark_streams_blocked(uni, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% 0-RTT sending is client-only (RFC 9000 §17.2.3), here as in the
%% handshaking state: a server handler answering early data delivered
%% before the handshake completes must queue, or the response goes out
%% as a 0-RTT packet the client can never decrypt.
idle(
    cast,
    {send_data_async, StreamId, Data, Fin},
    #state{cfg = #conn_cfg{role = client}, hs = #hs{early_keys = EarlyKeys}} = State
) when EarlyKeys =/= undefined ->
    zero_rtt_sends([{async, StreamId, Data, Fin}], State);
idle(
    {call, From},
    {send_data, StreamId, Data, Fin},
    #state{cfg = #conn_cfg{role = client}, hs = #hs{early_keys = EarlyKeys}} = State
) when EarlyKeys =/= undefined ->
    zero_rtt_sends([{From, StreamId, Data, Fin}], State);
idle(
    {call, From},
    {send_data, StreamId, Data, Fin},
    #state{
        pending_data = Pending
    } = State
) ->
    case length(Pending) >= ?MAX_PENDING_DATA_ENTRIES of
        true ->
            {keep_state, State, [{reply, From, {error, pending_data_limit}}]};
        false ->
            NewPending = Pending ++ [{StreamId, Data, Fin}],
            {keep_state, State#state{pending_data = NewPending}, [{reply, From, ok}]}
    end;
idle(info, {Udp, Socket, IP, Port, _}, #state{socket = Socket} = State) when
    ?UNKNOWN_SERVER(Udp, IP, Port, State)
->
    {keep_state, State};
idle(info, {udp, Socket, _IP, _Port, Data}, #state{socket = Socket} = State) ->
    NewState = handle_packet(Data, State),
    %% Flush batched packets and timers after processing incoming data
    FlushedState = flush_event(NewState, event),
    check_state_transition(idle, FlushedState);
idle(info, {udp_batch, Socket, _IP, _Port, Packets}, #state{socket = Socket} = State) ->
    NewState = handle_packets_batch(Packets, State),
    FlushedState = flush_event(NewState, event),
    check_state_transition(idle, FlushedState);
%% Server receives packets from listener
idle(info, {quic_packet, Data, RemoteAddr}, #state{cfg = #conn_cfg{role = server}} = State) ->
    NewState = handle_packet(RemoteAddr, Data, State),
    %% Flush batched packets and timers after processing incoming data
    FlushedState = flush_event(NewState, event),
    check_state_transition(idle, FlushedState);
%% Server receives batched packets from listener (GRO optimization)
idle(info, {quic_packets, Packets, RemoteAddr}, #state{cfg = #conn_cfg{role = server}} = State) ->
    NewState = handle_packets_batch(RemoteAddr, Packets, State),
    FlushedState = flush_event(NewState, event),
    check_state_transition(idle, FlushedState);
idle(cast, process, #state{cfg = #conn_cfg{role = client, active_n = N}} = State) ->
    %% Re-enable socket for receiving (client only - server uses listener's socket)
    client_rearm_active(State, N),
    {keep_state, State};
idle(cast, process, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% Server connections receive via listener, don't touch socket options
    {keep_state, State};
idle(cast, {close, Reason}, State) ->
    %% Close in idle state - no keys yet, just transition to draining
    emit_qlog_state_change(idle, draining, State),
    State1 = initiate_close(Reason, State),
    NewState = flush_event(State1, event),
    {next_state, draining, NewState};
idle({call, From}, has_early_keys, #state{hs = #hs{early_keys = EK}} = State) ->
    {keep_state, State, [{reply, From, EK =/= undefined}]};
%% What is known of the peer so far: for 0-RTT, the parameters remembered
%% with the ticket (RFC 9000 Section 7.4.1, RFC 9221 Section 3).
idle({call, From}, get_peer_transport_params, #state{transport_params = TP} = State) ->
    {keep_state, State, [{reply, From, {ok, TP}}]};
idle({call, From}, datagram_max_size, State) ->
    {keep_state, State, [{reply, From, max(0, datagram_budget(State))}]};
idle({call, From}, early_data_accepted, State) ->
    {keep_state, State, [{reply, From, unknown}]};
idle(info, {path_validation_timeout, _}, _State) ->
    {keep_state_and_data, postpone};
idle(EventType, EventContent, State) ->
    handle_common_event(EventType, EventContent, idle, State).

%% ----- HANDSHAKING STATE -----

handshaking(enter, idle, State) ->
    {keep_state, arm_disconnect_timer(State)};
handshaking({call, From}, get_ref, #state{cfg = #conn_cfg{conn_ref = Ref}} = State) ->
    {keep_state, State, [{reply, From, Ref}]};
handshaking({call, From}, get_state, State) ->
    {keep_state, State, [{reply, From, {handshaking, state_to_map(State)}}]};
handshaking({call, From}, peername, #state{remote_addr = Addr} = State) ->
    {keep_state, State, [{reply, From, {ok, Addr}}]};
handshaking({call, From}, sockname, State) ->
    {keep_state, State, [{reply, From, {ok, current_sockname(State)}}]};
handshaking({call, From}, {set_owner, NewOwner}, State) ->
    {keep_state, reown(State, NewOwner), [{reply, From, ok}]};
handshaking({call, From}, {hand_over, NewOwner}, State) ->
    hand_over_owner(From, NewOwner, none, State);
handshaking(cast, {set_owner, NewOwner}, State) ->
    {keep_state, reown(State, NewOwner)};
%% 0-RTT: Allow opening streams during handshake if early keys are available
handshaking({call, From}, open_stream, #state{hs = #hs{early_keys = undefined}} = State) ->
    %% No early keys, must wait for handshake to complete
    {keep_state, State, [{reply, From, {error, not_connected}}]};
handshaking({call, From}, open_stream, #state{hs = #hs{early_keys = _EarlyKeys}} = State) ->
    %% Early keys available, can open stream for 0-RTT
    case do_open_stream(State) of
        {ok, StreamId, NewState} ->
            {keep_state, NewState, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, mark_streams_blocked(bidi, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% 0-RTT: HTTP/3 opens its control and QPACK streams as early data, and
%% the connection can be past `idle' by the time it does (mirrors idle).
handshaking(
    {call, From}, open_unidirectional_stream, #state{hs = #hs{early_keys = undefined}} = State
) ->
    {keep_state, State, [{reply, From, {error, not_connected}}]};
handshaking({call, From}, open_unidirectional_stream, State) ->
    case do_open_unidirectional_stream(State) of
        {ok, StreamId, NewState} ->
            {keep_state, NewState, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, mark_streams_blocked(uni, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% 0-RTT: Allow sending data during handshake if early keys are available
handshaking(
    cast,
    {send_data_async, StreamId, Data, Fin},
    #state{cfg = #conn_cfg{role = client}, hs = #hs{early_keys = EarlyKeys}} = State
) when EarlyKeys =/= undefined ->
    zero_rtt_sends([{async, StreamId, Data, Fin}], State);
handshaking(
    {call, From},
    {send_data, StreamId, Data, Fin},
    #state{cfg = #conn_cfg{role = client}, hs = #hs{early_keys = EarlyKeys}} = State
) when EarlyKeys =/= undefined ->
    %% Send as 0-RTT data. 0-RTT sending is a client-only affair (RFC
    %% 9000 §17.2.3): a server also holds early keys, but only for
    %% receiving. Answering early data before the handshake completes
    %% must not go out in a 0-RTT packet the client can never decrypt,
    %% so the server queues below and the data goes out 1-RTT on
    %% connected.
    zero_rtt_sends([{From, StreamId, Data, Fin}], State);
handshaking(
    {call, From},
    {send_data, StreamId, Data, Fin},
    #state{pending_data = Pending} = State
) ->
    %% No usable send keys yet, queue the data for later (with limit to
    %% prevent memory exhaustion)
    case length(Pending) >= ?MAX_PENDING_DATA_ENTRIES of
        true ->
            {keep_state, State, [{reply, From, {error, pending_data_limit}}]};
        false ->
            NewPending = Pending ++ [{StreamId, Data, Fin}],
            {keep_state, State#state{pending_data = NewPending}, [{reply, From, ok}]}
    end;
handshaking(info, {Udp, Socket, IP, Port, _}, #state{socket = Socket} = State) when
    ?UNKNOWN_SERVER(Udp, IP, Port, State)
->
    {keep_state, State};
handshaking(info, {udp, Socket, _IP, _Port, Data}, #state{socket = Socket} = State) ->
    NewState = handle_packet(Data, State),
    %% Flush batched packets and timers after processing incoming data
    FlushedState = flush_event(NewState, event),
    check_state_transition(handshaking, FlushedState);
handshaking(info, {udp_batch, Socket, _IP, _Port, Packets}, #state{socket = Socket} = State) ->
    NewState = handle_packets_batch(Packets, State),
    FlushedState = flush_event(NewState, event),
    check_state_transition(handshaking, FlushedState);
%% Server receives packets from listener
handshaking(info, {quic_packet, Data, RemoteAddr}, #state{cfg = #conn_cfg{role = server}} = State) ->
    NewState = handle_packet(RemoteAddr, Data, State),
    %% Flush batched packets and timers after processing incoming data
    FlushedState = flush_event(NewState, event),
    check_state_transition(handshaking, FlushedState);
%% Server receives batched packets from listener (GRO optimization)
handshaking(
    info, {quic_packets, Packets, RemoteAddr}, #state{cfg = #conn_cfg{role = server}} = State
) ->
    NewState = handle_packets_batch(RemoteAddr, Packets, State),
    FlushedState = flush_event(NewState, event),
    check_state_transition(handshaking, FlushedState);
handshaking(cast, process, #state{cfg = #conn_cfg{role = client, active_n = N}} = State) ->
    %% Re-enable socket for receiving (client only - server uses listener's socket)
    client_rearm_active(State, N),
    {keep_state, State};
handshaking(cast, process, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% Server connections receive via listener, don't touch socket options
    {keep_state, State};
handshaking(cast, {close, Reason}, State) ->
    %% Close during handshake - may not have app keys yet
    emit_qlog_state_change(handshaking, draining, State),
    State1 = initiate_close(Reason, State),
    NewState = flush_event(State1, event),
    {next_state, draining, NewState};
handshaking({call, From}, has_early_keys, #state{hs = #hs{early_keys = EK}} = State) ->
    {keep_state, State, [{reply, From, EK =/= undefined}]};
%% What is known of the peer so far: for 0-RTT, the parameters remembered
%% with the ticket (RFC 9000 Section 7.4.1, RFC 9221 Section 3).
handshaking({call, From}, get_peer_transport_params, #state{transport_params = TP} = State) ->
    {keep_state, State, [{reply, From, {ok, TP}}]};
handshaking({call, From}, datagram_max_size, State) ->
    {keep_state, State, [{reply, From, max(0, datagram_budget(State))}]};
handshaking({call, From}, early_data_accepted, State) ->
    {keep_state, State, [{reply, From, unknown}]};
handshaking(info, {path_validation_timeout, _}, _State) ->
    {keep_state_and_data, postpone};
handshaking(EventType, EventContent, State) ->
    handle_common_event(EventType, EventContent, handshaking, State).

%% ----- CONNECTED STATE -----

connected(
    enter,
    OldState,
    #state{
        owner = Owner,
        alpn = Alpn,
        pending_data = Pending,
        transport_params = TransportParams,
        cfg = #conn_cfg{
            role = Role,
            active_n = ActiveN
        },
        hs = #hs{
            negotiated_group = NegGroup,
            negotiated_scheme = NegScheme
        }
    } = State
) when
    OldState =:= handshaking; OldState =:= idle
->
    %% Notify owner that connection is established
    Info = #{
        alpn => Alpn,
        alpn_protocol => Alpn,
        transport_params => TransportParams,
        negotiated_group => NegGroup,
        negotiated_scheme => NegScheme
    },
    Owner ! {quic, self(), {connected, Info}},
    %% For client connections, ensure socket is active for receiving
    %% Server connections receive via listener (quic_packet messages)
    case Role of
        client -> client_rearm_active(State, ActiveN);
        server -> ok
    end,
    %% Send any data that was queued before connection established
    State1 = arm_disconnect_timer(State#state{pending_data = []}),
    %% 0-RTT data the window held back goes first, as 1-RTT.
    State2 = send_pending_data(Pending, send_held(State1)),
    %% RFC 9000 Section 9.6: Client validates server's preferred address
    State3 =
        case Role of
            client ->
                case maps:get(preferred_address, TransportParams, undefined) of
                    undefined ->
                        State2;
                    PA when is_record(PA, preferred_address) ->
                        maybe_probe_preferred_address(record_preferred_address(PA, State2));
                    _ ->
                        State2
                end;
            server ->
                State2
        end,
    %% RFC 9000 §8.1.3: server issues a NEW_TOKEN so the client can
    %% skip retry on the next reconnect. Only when a token secret is
    %% available; clients don't issue tokens.
    State3b = maybe_send_new_token(State3),
    %% Refresh activity and arm the keep-alive timer now that we're connected:
    %% its handler runs only in the connected state, so arming it earlier
    %% would risk a handshake-phase fire being dropped without a re-arm. The
    %% idle timer was already armed at init.
    State4 = set_keep_alive_timer(update_last_activity(resolve_keep_alive_interval(State3b))),
    %% RFC 9000 §5.1.1: give the peer spare CIDs to migrate onto. This is
    %% the first point where both halves are in place: the peer's
    %% active_connection_id_limit arrived with its transport parameters,
    %% and NEW_CONNECTION_ID travels in a 1-RTT packet, so the app keys
    %% the send path destructures must already exist.
    State4b = issue_new_connection_ids(State4),
    %% RFC 8899: Initialize PMTU discovery after handshake
    State5 = init_pmtu_probing(TransportParams, State4b),
    %% Everything queued above (pending data, NEW_TOKEN, the first PMTU
    %% probe) sits in the send batch; without a flush here it would
    %% only leave with the next event on this connection.
    {keep_state, flush_event(State5, event), [
        {{timeout, handshake_deadline}, cancel},
        {{timeout, settle_gc}, ?SETTLE_GC_MS, collect}
    ]};
connected({call, From}, get_ref, #state{cfg = #conn_cfg{conn_ref = Ref}} = State) ->
    {keep_state, State, [{reply, From, Ref}]};
connected({call, From}, get_state, State) ->
    {keep_state, State, [{reply, From, {connected, state_to_map(State)}}]};
connected({call, From}, peername, #state{remote_addr = Addr} = State) ->
    {keep_state, State, [{reply, From, {ok, Addr}}]};
connected({call, From}, sockname, State) ->
    {keep_state, State, [{reply, From, {ok, current_sockname(State)}}]};
connected({call, From}, peercert, #state{hs = #hs{peer_cert = undefined}} = State) ->
    {keep_state, State, [{reply, From, {error, no_peercert}}]};
connected({call, From}, peercert, #state{hs = #hs{peer_cert = Cert}} = State) ->
    {keep_state, State, [{reply, From, {ok, Cert}}]};
connected({call, From}, server_name, State) ->
    {keep_state, State, [{reply, From, sent_server_name(State)}]};
connected({call, From}, datagram_max_size, State) ->
    {keep_state, State, [{reply, From, max(0, datagram_budget(State))}]};
connected({call, From}, datagram_stats, State) ->
    {keep_state, State, [{reply, From, datagram_stats_snapshot(State)}]};
connected({call, From}, {set_owner, NewOwner}, #state{alpn = Alpn, transport_params = TP} = State) ->
    %% Notify new owner that connection is already established
    Info = #{alpn => Alpn, alpn_protocol => Alpn, transport_params => TP},
    NewOwner ! {quic, self(), {connected, Info}},
    {keep_state, reown(State, NewOwner), [{reply, From, ok}]};
connected({call, From}, {hand_over, NewOwner}, #state{alpn = Alpn, transport_params = TP} = State) ->
    Info = #{alpn => Alpn, alpn_protocol => Alpn, transport_params => TP},
    hand_over_owner(From, NewOwner, {connected, Info}, State);
connected(cast, {set_owner, NewOwner}, #state{alpn = Alpn, transport_params = TP} = State) ->
    %% Notify new owner that connection is already established
    Info = #{alpn => Alpn, alpn_protocol => Alpn, transport_params => TP},
    NewOwner ! {quic, self(), {connected, Info}},
    {keep_state, reown(State, NewOwner)};
connected({call, From}, {send_datagram, Data}, State) ->
    coalesced_datagrams([{From, Data}], State);
connected({call, From}, {send_data, StreamId, Data, Fin}, State) ->
    coalesced_sends([{From, StreamId, Data, Fin}], State);
connected({call, From}, open_stream, State) ->
    case do_open_stream(State) of
        {ok, StreamId, NewState} ->
            {keep_state, NewState, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            %% RFC 9000 Section 19.14
            State1 = send_frame(
                {streams_blocked, bidi, State#state.max_streams_bidi_remote},
                mark_streams_blocked(bidi, State)
            ),
            {keep_state, flush_event(State1, event), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, open_unidirectional_stream, State) ->
    case do_open_unidirectional_stream(State) of
        {ok, StreamId, NewState} ->
            {keep_state, NewState, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            %% RFC 9000 Section 19.14
            State1 = send_frame(
                {streams_blocked, uni, State#state.max_streams_uni_remote},
                mark_streams_blocked(uni, State)
            ),
            {keep_state, flush_event(State1, event), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {close_stream, StreamId, ErrorCode}, State) ->
    case do_close_stream(StreamId, ErrorCode, State) of
        {ok, NewState} ->
            {keep_state, flush_event(NewState, event), [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% RESET_STREAM_AT: Reset with reliable delivery up to ReliableSize
%% (draft-ietf-quic-reliable-stream-reset-11 Section 5)
connected(
    {call, From}, {set_stream_reliable_size, StreamId, Size}, #state{streams = Streams} = State
) ->
    case Streams of
        #{StreamId := Stream} ->
            NewStreams = Streams#{StreamId := Stream#stream_state{reliable_size = Size}},
            {keep_state, State#state{streams = NewStreams}, [{reply, From, ok}]};
        _ ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end;
connected({call, From}, {notify_stream_acked, StreamId}, State) ->
    case do_notify_stream_acked(StreamId, State) of
        {ok, NewState} ->
            {keep_state, NewState, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {reset_stream_at, StreamId, ErrorCode, ReliableSize}, State) ->
    case do_reset_stream_at(StreamId, ErrorCode, ReliableSize, State) of
        {ok, NewState} ->
            {keep_state, flush_event(NewState, event), [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% STOP_SENDING: Request peer to stop sending on a stream (RFC 9000 Section 19.5)
connected({call, From}, {stop_sending, StreamId, ErrorCode}, State) ->
    case do_stop_sending(StreamId, ErrorCode, State) of
        {ok, NewState} ->
            {keep_state, flush_event(NewState, event), [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% Stream prioritization (RFC 9218)
connected({call, From}, {set_stream_priority, StreamId, Urgency, Incremental}, State) ->
    case do_set_stream_priority(StreamId, Urgency, Incremental, State) of
        {ok, NewState} ->
            {keep_state, NewState, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {get_stream_priority, StreamId}, State) ->
    case do_get_stream_priority(StreamId, State) of
        {ok, Priority} ->
            {keep_state, State, [{reply, From, {ok, Priority}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% Congestion control
connected({call, From}, {set_congestion_control, Algorithm}, State) ->
    case do_set_congestion_control(Algorithm, State) of
        {ok, NewState} ->
            {keep_state, NewState, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
%% Stream deadlines
connected({call, From}, {set_stream_deadline, StreamId, TimeoutMs, Opts}, State) ->
    case do_set_stream_deadline(StreamId, TimeoutMs, Opts, State) of
        {ok, NewState} ->
            {keep_state, NewState, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {cancel_stream_deadline, StreamId}, State) ->
    case do_cancel_stream_deadline(StreamId, State) of
        {ok, NewState} ->
            {keep_state, NewState, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {get_stream_deadline, StreamId}, State) ->
    case do_get_stream_deadline(StreamId, State) of
        {ok, Result} ->
            {keep_state, State, [{reply, From, {ok, Result}}]};
        {error, Reason} ->
            {keep_state, State, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {setopts, _Opts}, State) ->
    {keep_state, State, [{reply, From, ok}]};
connected(
    {call, From},
    get_send_queue_info,
    #state{
        send_queue_bytes = Bytes,
        cc_state = CCState,
        cfg = #conn_cfg{
            congestion_threshold = Threshold
        }
    } = State
) ->
    Cwnd = quic_cc:cwnd(CCState),
    InFlight = quic_cc:bytes_in_flight(CCState),
    InRecovery = quic_cc:in_recovery(CCState),
    %% Congested if queue > cwnd * threshold OR in recovery with queue > cwnd
    Congested = (Bytes > Cwnd * Threshold) orelse (InRecovery andalso Bytes > Cwnd),
    Info = #{
        bytes => Bytes,
        cwnd => Cwnd,
        in_flight => InFlight,
        in_recovery => InRecovery,
        congested => Congested
    },
    {keep_state, State, [{reply, From, {ok, Info}}]};
connected(
    {call, From},
    get_path_stats,
    #state{
        send_queue_bytes = Bytes,
        cc_state = CCState,
        loss_state = LossState,
        cfg = #conn_cfg{
            congestion_threshold = Threshold
        }
    } = State
) ->
    Cwnd = quic_cc:cwnd(CCState),
    InFlight = quic_cc:bytes_in_flight(CCState),
    InRecovery = quic_cc:in_recovery(CCState),
    Congested = (Bytes > Cwnd * Threshold) orelse (InRecovery andalso Bytes > Cwnd),
    %% quic_loss tracks RTT in milliseconds; the public contract is
    %% microseconds. Convert at read time so the underlying state
    %% stays untouched. min_rtt is `infinity' before the first sample
    %% lands; surface it as 0 so callers can rely on non_neg_integer.
    MinRttMs =
        case quic_rtt:min(quic_loss:rtt(LossState)) of
            infinity -> 0;
            M -> M
        end,
    Stats = #{
        srtt => quic_rtt:smoothed(quic_loss:rtt(LossState)) * 1000,
        latest_rtt => quic_rtt:latest(quic_loss:rtt(LossState)) * 1000,
        min_rtt => MinRttMs * 1000,
        rtt_var => quic_rtt:var(quic_loss:rtt(LossState)) * 1000,
        cwnd => Cwnd,
        bytes_in_flight => InFlight,
        in_recovery => InRecovery,
        congested => Congested
    },
    {keep_state, State, [{reply, From, {ok, Stats}}]};
connected(
    {call, From},
    get_stats,
    #state{
        data_received = DataRecv,
        data_sent = DataSent,
        socket_state = SocketState,
        hs = #hs{
            zero_rtt_stream_ids = ZeroRttStreams
        }
    } = State
) ->
    %% Return packet counts for liveness detection (net_kernel uses
    %% recv count to verify peer is alive) plus send-path batching
    %% counters for benchmarks and tests.
    {Flushes, Coalesced, GSOFlushes, Pending} = send_batch_counters(SocketState),
    Stats = #{
        packets_received => count(?C_PACKETS_RECEIVED, State),
        packets_sent => count(?C_PACKETS_SENT, State),
        data_received => DataRecv,
        data_sent => DataSent,
        ack_sent => count(?C_ACK_SENT, State),
        retransmits => count(?C_RETRANSMITS, State),
        %% Size of every QUIC packet sent, retransmissions and probes
        %% included, as packets_sent counts them.
        bytes_sent => count(?C_BYTES_SENT, State),
        %% Packets loss detection declared lost and their size. A packet
        %% acknowledged after it was declared lost stays counted.
        packets_lost => count(?C_PACKETS_LOST, State),
        bytes_lost => count(?C_BYTES_LOST, State),
        %% Streams that carried 0-RTT-encrypted data and kept it. A
        %% rejection clears them (RFC 9001 Section 4.6.2), so a non-zero
        %% value here means early data was sent and the server took it.
        zero_rtt_streams => sets:size(ZeroRttStreams),
        %% Writes refused as backpressure; each is logged at debug only.
        send_queue_full_refusals => count(?C_SEND_QUEUE_FULL_REFUSALS, State),
        batch_flushes => Flushes,
        packets_coalesced => Coalesced,
        gso_flushes => GSOFlushes,
        %% Packets built but not yet handed to the socket. Non-zero
        %% between events means a handler forgot to flush.
        send_batch_pending => Pending
    },
    {keep_state, State, [{reply, From, {ok, Stats}}]};
connected({call, From}, get_peer_transport_params, #state{transport_params = TP} = State) ->
    {keep_state, State, [{reply, From, {ok, TP}}]};
connected({call, From}, send_ping, State) ->
    %% Waits for the congestion window when it is full.
    NewState = send_frame(ping, State),
    {keep_state, flush_event(NewState, event), [{reply, From, ok}]};
connected({call, From}, get_mtu, State) ->
    MTU = get_current_mtu(State),
    {keep_state, State, [{reply, From, {ok, MTU}}]};
connected({call, From}, key_update, #state{key_state = undefined} = State) ->
    {keep_state, State, [{reply, From, {error, no_keys}}]};
connected({call, From}, key_update, #state{key_state = KeyState} = State) ->
    case quic_loss:handshake_confirmed(State#state.loss_state) of
        false ->
            %% RFC 9001 Section 6.1: not before the handshake is confirmed
            {keep_state, State, [{reply, From, {error, handshake_not_confirmed}}]};
        true ->
            case KeyState of
                #key_update_state{update_state = idle, prev_keys = undefined} ->
                    %% Initiate key update
                    NewState = initiate_key_update(State),
                    {keep_state, NewState, [{reply, From, ok}]};
                #key_update_state{update_state = idle} ->
                    %% RFC 9001 Section 6.5: the previous keys are held for
                    %% three PTOs after the update that replaced them was
                    %% confirmed, and so are the peer's.
                    {keep_state, State, [{reply, From, {error, key_update_too_soon}}]};
                _ ->
                    %% Key update already in progress
                    {keep_state, State, [{reply, From, {error, key_update_in_progress}}]}
            end
    end;
%% Handle connection migration request (RFC 9000 Section 9)
connected({call, From}, Migrate, #state{cfg = #conn_cfg{role = server}} = State) when
    Migrate =:= migrate; element(1, Migrate) =:= migrate
->
    {keep_state, State, [{reply, From, {error, not_supported_on_server}}]};
connected({call, From}, migrate, #state{mig = #mig{peer_disable_migration = true}} = State) ->
    %% Peer disabled migration via transport params
    {keep_state, State, [{reply, From, {error, migration_disabled}}]};
connected({call, From}, migrate, #state{remote_addr = RemoteAddr} = State) ->
    %% RFC 9000 Section 9.5: an endpoint with no unused CID cannot probe a
    %% new path, so the pool is checked before the socket is rebound. The
    %% other order leaves the connection on a new local address still using
    %% the old path's CID, which is the reuse the section forbids.
    case {quic_loss:handshake_confirmed(State#state.loss_state), has_unused_cid(State)} of
        {false, _} ->
            %% RFC 9000 Section 9
            {keep_state, State, [{reply, From, {error, handshake_not_confirmed}}]};
        {true, false} ->
            {keep_state, State, [{reply, From, {error, no_available_connection_id}}]};
        {true, true} ->
            case rebind_client_socket(State) of
                {ok, State1} ->
                    {keep_state, migrate_to(RemoteAddr, State1), [{reply, From, ok}]};
                {error, Reason} ->
                    {keep_state, State, [{reply, From, {error, Reason}}]}
            end
    end;
%% Handle migration with options
connected(
    {call, From}, {migrate, _Opts}, #state{mig = #mig{peer_disable_migration = true}} = State
) ->
    {keep_state, State, [{reply, From, {error, migration_disabled}}]};
connected({call, From}, {migrate, _Opts}, #state{remote_addr = RemoteAddr} = State) ->
    case {quic_loss:handshake_confirmed(State#state.loss_state), has_unused_cid(State)} of
        {false, _} ->
            {keep_state, State, [{reply, From, {error, handshake_not_confirmed}}]};
        {true, false} ->
            {keep_state, State, [{reply, From, {error, no_available_connection_id}}]};
        {true, true} ->
            case rebind_client_socket(State) of
                {ok, State1} ->
                    {keep_state, migrate_to(RemoteAddr, State1), [{reply, From, ok}]};
                {error, Reason} ->
                    {keep_state, State, [{reply, From, {error, Reason}}]}
            end
    end;
connected(info, {Udp, Socket, IP, Port, _}, #state{socket = Socket} = State) when
    ?UNKNOWN_SERVER(Udp, IP, Port, State)
->
    {keep_state, State};
connected(info, {udp, Socket, IP, Port, Data}, #state{socket = Socket} = State) ->
    %% Track packet source for PATH_RESPONSE routing (RFC 9000 Section 8.2.2)
    State1 = State#state{current_packet_source = {IP, Port}, recv_pass = true},
    NewState = handle_packet(Data, State1),
    %% Drain any further datagrams already in the mailbox into this
    %% pass, then flush ACKs / batches / timers once for the lot.
    FinalState = flush_event(flush_recv_pass(drain_recv_msgs(NewState, ?RECV_DRAIN_MAX)), pass),
    check_state_transition(connected, FinalState);
%% Client receives a whole GRO train from the receiver process as one
%% message; processing it in one pass amortizes the per-event flushes
%% over the train.
connected(info, {udp_batch, Socket, IP, Port, Packets}, #state{socket = Socket} = State) ->
    State1 = State#state{current_packet_source = {IP, Port}, recv_pass = true},
    NewState = handle_packets_batch(Packets, State1),
    FinalState = flush_event(flush_recv_pass(drain_recv_msgs(NewState, ?RECV_DRAIN_MAX)), pass),
    check_state_transition(connected, FinalState);
%% Server receives packets from listener
connected(info, {quic_packet, Data, RemoteAddr}, #state{cfg = #conn_cfg{role = server}} = State) ->
    NewState = server_recv_pass([Data], RemoteAddr, undefined, State),
    FinalState = flush_event(flush_recv_pass(drain_recv_msgs(NewState, ?RECV_DRAIN_MAX)), pass),
    check_state_transition(connected, FinalState);
%% Server receives a packet on a preferred-address socket
connected(
    info, {quic_packet, Data, RemoteAddr, Via}, #state{cfg = #conn_cfg{role = server}} = State
) ->
    NewState = server_recv_pass([Data], RemoteAddr, Via, State),
    FinalState = flush_event(flush_recv_pass(drain_recv_msgs(NewState, ?RECV_DRAIN_MAX)), pass),
    check_state_transition(connected, FinalState);
%% Server receives batched packets from listener (GRO optimization)
connected(
    info, {quic_packets, Packets, RemoteAddr}, #state{cfg = #conn_cfg{role = server}} = State
) ->
    NewState = server_recv_pass(Packets, RemoteAddr, undefined, State),
    FinalState = flush_event(flush_recv_pass(drain_recv_msgs(NewState, ?RECV_DRAIN_MAX)), pass),
    check_state_transition(connected, FinalState);
%% Path validation timeout - stay on current path if validation fails
%% Match on token (not timer ref) to correlate with specific validation attempt
connected(
    info,
    {path_validation_timeout, Token},
    #state{mig = #mig{path_validation_token = Token}} = State
) when Token =/= undefined ->
    %% Token matches - this is the current validation attempt
    _ = cancel_timer((State#state.mig)#mig.path_validation_timer),
    State1 = State#state{
        mig = (State#state.mig)#mig{
            path_validation_timer = undefined, path_validation_token = undefined
        }
    },
    case handle_path_validation_timeout(State1) of
        {keep_state, State2} ->
            State3 = tell_peer_address(State#state.remote_addr, State2),
            %% Going back can retire one ID too many, which closes.
            check_state_transition(connected, flush_event(State3, event));
        no_validated_address ->
            %% RFC 9000 Section 9.3.2: with no validated address to go
            %% back to, the connection closes silently.
            emit_qlog_state_change(connected, draining, State1),
            {next_state, draining, initiate_close(path_validation_failed, State1)}
    end;
connected(info, {path_validation_timeout, _StaleToken}, State) ->
    %% Stale token from canceled validation - ignore
    {keep_state, State};
connected(info, {path_probe_timeout, Addr, Data}, State) ->
    %% Giving a path up retires its ID, and one too many closes.
    State1 = handle_path_probe_timeout(Addr, Data, State),
    check_state_transition(connected, flush_event(State1, event));
%% RFC 9001 Section 6.6: the keys are near their limit and the peer has not
%% confirmed the last key update, so the connection closes.
connected(cast, aead_limit, State) ->
    case key_update_overdue(State) of
        true ->
            Closed = close_with_error(
                app, transport, ?QUIC_AEAD_LIMIT_REACHED, 0, <<"confidentiality limit">>, State
            ),
            check_state_transition(connected, flush_event(Closed, event));
        false ->
            {keep_state, State}
    end;
connected(cast, {close, Reason}, State) ->
    emit_qlog_state_change(connected, draining, State),
    State1 = initiate_close(Reason, State),
    NewState = flush_event(State1, event),
    {next_state, draining, NewState};
%% Async send data - fire-and-forget for high throughput
connected(cast, {send_data_async, StreamId, Data, Fin}, State) ->
    coalesced_sends([{async, StreamId, Data, Fin}], State);
connected(cast, process, #state{cfg = #conn_cfg{role = client, active_n = N}} = State) ->
    %% Re-enable socket for receiving (client only - server uses listener's socket)
    client_rearm_active(State, N),
    {keep_state, State};
connected(cast, process, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% Server connections receive via listener, don't touch socket options
    {keep_state, State};
%% Handle delayed ACK timer (RFC 9000 §13.2.1 / RFC 9221 §5.2).
%% Validates reference to ignore stale timer events.
connected(info, {timeout, Ref, send_delayed_ack}, #state{ack_timer = Ref} = State) ->
    %% send_app_ack/1 clears ack_timer + ack_elicited_count.
    State1 = send_app_ack(State),
    NewState = flush_event(State1, event),
    {keep_state, NewState};
connected(info, {timeout, _StaleRef, send_delayed_ack}, State) ->
    %% Stale timer — ignore.
    {keep_state, State};
%% Handle PMTU probe timeout (RFC 8899)
%% Validates reference to ignore stale timer events
connected(
    info,
    {timeout, Ref, pmtu_probe_timeout},
    #state{pmtu_probe_timer = Ref, pmtu_state = PMTUState} = State
) when
    Ref =/= undefined
->
    NewPMTUState = quic_pmtu:on_probe_timeout(PMTUState),
    State1 = State#state{
        pmtu_state = NewPMTUState,
        pmtu_probe_timer = undefined
    },
    %% Retry probing if needed
    State2 = maybe_send_pmtu_probe(State1),
    {keep_state, State2};
connected(info, {timeout, _StaleRef, pmtu_probe_timeout}, State) ->
    %% Stale PMTU probe timer - ignore
    {keep_state, State};
%% Handle PMTU raise timer (periodic re-probing)
%% Validates reference to ignore stale timer events
connected(
    info,
    {timeout, Ref, pmtu_raise_timeout},
    #state{pmtu_raise_timer = Ref, pmtu_state = PMTUState} = State
) when
    Ref =/= undefined
->
    %% Probe higher from current MTU (don't reset to base)
    NewPMTUState = quic_pmtu:on_raise_timer(PMTUState),
    State1 = State#state{
        pmtu_state = NewPMTUState,
        pmtu_raise_timer = undefined
    },
    State2 = maybe_send_pmtu_probe(State1),
    {keep_state, State2};
connected(info, {timeout, _StaleRef, pmtu_raise_timeout}, State) ->
    %% Stale PMTU raise timer - ignore
    {keep_state, State};
%% Handle stream deadline expiry
connected(info, {timeout, TimerRef, {stream_deadline, StreamId}}, State) ->
    case State#state.streams of
        #{StreamId := #stream_state{deadline_timer = TimerRef}} ->
            case handle_stream_deadline_expired(StreamId, State) of
                {ok, NewState} ->
                    {keep_state, NewState};
                {error, _Reason} ->
                    %% Stream already closed or doesn't exist
                    {keep_state, State}
            end;
        _ ->
            %% Fired just before the deadline was cancelled or set again.
            {keep_state, State}
    end;
connected({call, From}, has_early_keys, #state{hs = #hs{early_keys = EK}} = State) ->
    {keep_state, State, [{reply, From, EK =/= undefined}]};
connected({call, From}, early_data_accepted, #state{hs = #hs{early_data_accepted = EDA}} = State) ->
    {keep_state, State, [{reply, From, EDA}]};
connected(EventType, EventContent, State) ->
    handle_common_event(EventType, EventContent, connected, State).

%% ----- DRAINING STATE -----

draining(
    enter,
    _OldState,
    #state{
        owner = Owner,
        close_reason = Reason,
        loss_state = LossState,
        cfg = #conn_cfg{
            qlog_ctx = QlogCtx
        }
    } = State
) ->
    %% Extract reason phrase for qlog
    ReasonPhrase =
        case Reason of
            {app_error, _, Phrase} -> Phrase;
            {peer_closed, application, _, Phrase} -> Phrase;
            {peer_closed, transport, _, _, Phrase} -> Phrase;
            _ -> undefined
        end,
    %% Emit qlog connection_closed event
    quic_qlog:connection_closed(QlogCtx, close_reason_to_code(Reason), ReasonPhrase),

    Owner ! {quic, self(), {closed, Reason}},
    %% Start drain timer (3 * PTO per RFC 9000 Section 10.2), without backoff
    DrainTimeout =
        case LossState of
            % Fallback if loss state not initialized
            undefined -> 3000;
            _ -> 3 * quic_loss:base_pto(LossState)
        end,
    TimerRef = erlang:send_after(DrainTimeout, self(), drain_timeout),
    {keep_state, State#state{timer_ref = TimerRef}};
draining({call, From}, get_state, State) ->
    {keep_state, State, [{reply, From, {draining, state_to_map(State)}}]};
%% The same answer as once the process is gone; the owner was told why.
draining({call, From}, {set_owner, _NewOwner}, State) ->
    {keep_state, State, [{reply, From, {error, closed}}]};
draining({call, From}, {hand_over, _NewOwner}, State) ->
    {keep_state, State, [{reply, From, {error, closed}}]};
draining(info, drain_timeout, State) ->
    {next_state, closed, State};
draining(info, {udp, _Socket, IP, Port, _Data}, State) ->
    {keep_state, closing_reply({IP, Port}, State)};
draining(info, {udp_batch, _Socket, IP, Port, Packets}, State) ->
    {keep_state, closing_reply({IP, Port}, length(Packets), State)};
draining(info, {quic_packet, _Data, RemoteAddr}, State) ->
    {keep_state, closing_reply(RemoteAddr, undefined, 1, State)};
draining(info, {quic_packet, _Data, RemoteAddr, Via}, State) ->
    {keep_state, closing_reply(RemoteAddr, Via, 1, State)};
draining(info, {quic_packets, Packets, RemoteAddr}, State) ->
    {keep_state, closing_reply(RemoteAddr, undefined, length(Packets), State)};
draining(cast, {close, _Reason}, State) ->
    %% Ignore duplicate close requests - already draining
    {keep_state, State};
%% The draining period outlives the owner (RFC 9000 §10.2): stopping now
%% would drop the CIDs and answer the peer's retransmitted close with a
%% stateless reset.
draining(info, {'DOWN', Mon, process, _Pid, _Reason}, #state{owner_mon = Mon} = State) ->
    {keep_state, State};
draining({call, From}, has_early_keys, #state{hs = #hs{early_keys = EK}} = State) ->
    {keep_state, State, [{reply, From, EK =/= undefined}]};
draining({call, From}, early_data_accepted, #state{hs = #hs{early_data_accepted = EDA}} = State) ->
    {keep_state, State, [{reply, From, EDA}]};
draining(EventType, EventContent, State) ->
    handle_common_event(EventType, EventContent, draining, State).

%% RFC 9000 Section 10.2.1: after a close of our own, packets from the
%% peer's address on the current path's socket are answered with the
%% CONNECTION_CLOSE again, on the 1st, 2nd, 4th, 8th... packet. After
%% the peer's close, or an idle timeout, nothing is sent.
closing_reply(Addr, State) ->
    closing_reply(Addr, 1, State).

closing_reply(Addr, N, State) ->
    closing_reply(Addr, current_via(State), N, State).

closing_reply(
    Addr,
    Via,
    N,
    #state{remote_addr = Addr, closing_frame = {Level, Frame}, closing_recv = Recv} = State
) when Level =/= none ->
    case Via =:= current_via(State) of
        true ->
            Recv1 = Recv + N,
            State1 = State#state{closing_recv = Recv1},
            case 1 bsl floor_log2(Recv1) > Recv of
                true -> flush_event(emit_close_at_level(Level, Frame, State1), event);
                false -> State1
            end;
        false ->
            State
    end;
closing_reply(_Addr, _Via, _N, State) ->
    State.

floor_log2(N) -> floor_log2(N, 0).

floor_log2(1, Acc) -> Acc;
floor_log2(N, Acc) -> floor_log2(N bsr 1, Acc + 1).

%% ----- CLOSED STATE -----

closed(enter, _OldState, State) ->
    {stop, normal, State};
closed({call, From}, get_state, State) ->
    {keep_state, State, [{reply, From, {closed, state_to_map(State)}}]};
closed({call, From}, has_early_keys, #state{hs = #hs{early_keys = EK}} = State) ->
    {keep_state, State, [{reply, From, EK =/= undefined}]};
closed({call, From}, early_data_accepted, #state{hs = #hs{early_data_accepted = EDA}} = State) ->
    {keep_state, State, [{reply, From, EDA}]};
closed(_EventType, _EventContent, State) ->
    {keep_state, State}.

%%====================================================================
%% Common Event Handling
%%====================================================================

handle_common_event(cast, notify_send_ready, _StateName, State) ->
    {keep_state, maybe_send_ready(State#state{send_ready_wanted = true})};
handle_common_event(cast, notify_fins_acked, _StateName, State) ->
    {keep_state, maybe_fins_acked(State#state{fins_acked_wanted = true})};
handle_common_event(cast, hold_peer_streams, _StateName, State) ->
    {keep_state, State#state{hold_peer_streams = true}};
handle_common_event(cast, {hold_peer_streams, App}, _StateName, State) ->
    {keep_state, State#state{hold_peer_streams = application(App, State)}};
handle_common_event(cast, release_credit, connected, #state{credit_hold = MaxData} = State) when
    MaxData =/= undefined
->
    State1 = raise_max_data(MaxData, State#state{credit_hold = undefined}),
    {keep_state, flush_after_grant(connected, release_withheld_credit(State1))};
handle_common_event(cast, release_credit, _StateName, #state{credit_hold = Hold}) when
    Hold =/= undefined
->
    {keep_state_and_data, postpone};
handle_common_event(cast, release_credit, _StateName, #state{
    cfg = #conn_cfg{role = server, listener = Listener}
}) when
    is_pid(Listener)
->
    ok = quic_listener:admitted(Listener, self()),
    keep_state_and_data;
handle_common_event(cast, release_credit, _StateName, _State) ->
    keep_state_and_data;
handle_common_event(cast, {set_stream_flow_control, StreamId, Mode}, StateName, State) ->
    {keep_state, flush_after_grant(StateName, set_recv_flow(StreamId, Mode, StateName, State))};
handle_common_event(cast, {stream_consumed, StreamId, Offset}, StateName, State) ->
    {keep_state, flush_after_grant(StateName, recv_consumed(StreamId, Offset, StateName, State))};
handle_common_event({call, From}, {stream_flow_control, StreamId, Mode}, StateName, State) ->
    case State#state.streams of
        #{StreamId := #stream_state{recv_flow = Mode}} ->
            {keep_state, State, [{reply, From, ok}]};
        #{StreamId := #stream_state{recv_offset = Delivered}} ->
            %% Bytes delivered before the switch count as consumed; credit
            %% waits only for what arrives after it.
            Flow =
                case Mode of
                    manual -> {manual, Delivered};
                    auto -> auto
                end,
            State1 = flush_after_grant(StateName, set_recv_flow(StreamId, Flow, StateName, State)),
            {keep_state, State1, [{reply, From, ok}]};
        _ ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end;
handle_common_event({call, From}, {consume, StreamId, Bytes}, StateName, State) ->
    case State#state.streams of
        #{StreamId := #stream_state{recv_flow = manual, recv_consumed = Consumed}} ->
            State1 = recv_consumed(StreamId, Consumed + Bytes, StateName, State),
            {keep_state, flush_after_grant(StateName, State1), [{reply, From, ok}]};
        #{StreamId := _} ->
            {keep_state, State, [{reply, From, ok}]};
        _ ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end;
handle_common_event(
    {call, From}, get_ref, _StateName, #state{cfg = #conn_cfg{conn_ref = Ref}} = State
) ->
    {keep_state, State, [{reply, From, Ref}]};
handle_common_event({call, From}, get_path_stats, _StateName, State) ->
    {keep_state, State, [{reply, From, {error, not_connected}}]};
handle_common_event(cast, handle_timeout, StateName, State) when
    StateName =/= draining andalso StateName =/= closed
->
    Now = erlang:monotonic_time(millisecond),
    case Now - State#state.last_activity > idle_timeout(State) of
        true -> {next_state, draining, initiate_close(idle_timeout, State)};
        false -> {keep_state, State}
    end;
%% The retained client Finished flight has its own schedule: resend it
%% until the server confirms the handshake. Nothing else is guaranteed
%% to be in flight once the statem has left `handshaking', so without
%% this a Finished lost twice was never resent.
%% `idle' is included because the early handshake runs there: a probe
%% for the Initial or Handshake space fires before the state machine has
%% reached `handshaking', and dropping it wedges the handshake.
handle_common_event(
    info, {timeout, Ref, pto_timeout}, StateName, #state{pto_timer = Ref} = State
) when
    Ref =/= undefined andalso
        (StateName =:= connected orelse StateName =:= handshaking orelse StateName =:= idle)
->
    case pto_due(State) of
        idle ->
            {keep_state, State#state{pto_timer = undefined, pto_armed_at = undefined}};
        {later, Remaining} ->
            {keep_state, arm_pto_timer(Remaining, State)};
        due ->
            State1 = State#state{pto_timer = undefined, pto_armed_at = undefined},
            case disconnect_timeout_expired(State1) of
                true when not is_tuple(State1#state.disconnect_timer) ->
                    disconnect_deadline(State1);
                _ when State1#state.pto_kind =:= loss ->
                    {keep_state, ensure_disconnect_timer(handle_loss_timeout(State1))};
                _ ->
                    %% Handle PTO timeout - send probe packet
                    {keep_state, ensure_disconnect_timer(handle_pto_timeout(State1))}
            end
    end;
handle_common_event(
    info, {timeout, Ref, disconnect_check}, StateName, #state{disconnect_timer = Ref} = State
) when
    Ref =/= undefined andalso (StateName =:= connected orelse StateName =:= handshaking)
->
    State1 = State#state{disconnect_timer = undefined},
    case disconnect_timeout_expired(State1) of
        true ->
            disconnect_deadline(State1);
        false when StateName =:= connected ->
            {keep_state, rearm_disconnect_timer(State1)};
        false ->
            {keep_state, arm_disconnect_timer(State1)}
    end;
handle_common_event(
    info,
    {timeout, Ref, disconnect_final},
    StateName,
    #state{disconnect_timer = {final, Ref}} = State
) when
    StateName =:= connected orelse StateName =:= handshaking
->
    State1 = State#state{disconnect_timer = undefined},
    case disconnect_timeout_expired(State1) of
        true -> {next_state, draining, declare_peer_dead(State1)};
        false when StateName =:= connected -> {keep_state, rearm_disconnect_timer(State1)};
        false -> {keep_state, arm_disconnect_timer(State1)}
    end;
handle_common_event(info, {timeout, _StaleRef, disconnect_final}, _StateName, State) ->
    {keep_state, State};
handle_common_event(
    info, {timeout, Ref, credit_retry}, StateName, #state{credit_timer = Ref} = State
) ->
    State1 = State#state{credit_timer = undefined},
    case StateName of
        connected ->
            State2 = tell_peer_address(State1#state.remote_addr, State1),
            {keep_state, flush_after_grant(connected, release_withheld_credit(State2))};
        handshaking ->
            %% Nothing is granted before `connected': what waits, waits on.
            {keep_state, arm_credit_retry(State1)};
        _ ->
            {keep_state, State1}
    end;
handle_common_event(info, {timeout, _StaleRef, credit_retry}, _StateName, State) ->
    {keep_state, State};
handle_common_event(
    info, {timeout, Ref, cid_reissue}, StateName, #state{cid_reissue_timer = Ref} = State
) ->
    State1 = State#state{cid_reissue_timer = undefined, cid_reissued = 0},
    case StateName of
        connected -> {keep_state, flush_event(replace_retired_cids(State1), event)};
        _ -> {keep_state, State1}
    end;
handle_common_event(info, {timeout, _StaleRef, cid_reissue}, _StateName, State) ->
    {keep_state, State};
handle_common_event(info, {timeout, _StaleRef, disconnect_check}, _StateName, State) ->
    %% Stale disconnect timer (ref doesn't match or wrong state)
    {keep_state, State};
handle_common_event(info, {timeout, _StaleRef, pto_timeout}, _StateName, State) ->
    %% Ignore stale PTO timer (ref doesn't match or wrong state)
    {keep_state, State};
handle_common_event(
    info, {timeout, Ref, pacing_timeout}, StateName, #state{pacing_timer = Ref} = State
) when
    Ref =/= undefined andalso
        (StateName =:= connected orelse StateName =:= handshaking orelse StateName =:= idle)
->
    %% Handle pacing timeout - process send queue
    NewState = handle_pacing_timeout(State#state{pacing_timer = undefined}),
    {keep_state, NewState};
handle_common_event(info, {timeout, _StaleRef, pacing_timeout}, _StateName, State) ->
    %% Ignore stale pacing timer (ref doesn't match or wrong state)
    {keep_state, State};
%% RFC 9001 Section 4.9.3: the 0-RTT disposal window closed (or claims
%% to - the deadline is re-checked, since a timer message can arrive
%% early). Any state name: keys can be dropped in idle through closed.
handle_common_event(
    info,
    {timeout, Ref, early_keys_discard_timeout},
    _StateName,
    #state{early_keys_discard_timer = Ref} = State
) when
    Ref =/= undefined andalso is_integer(State#state.early_keys_discard_deadline)
->
    Now = erlang:monotonic_time(millisecond),
    Deadline = State#state.early_keys_discard_deadline,
    case Now >= Deadline of
        true ->
            {keep_state,
                discard_early_keys(State#state{
                    early_keys_discard_timer = undefined,
                    early_keys_discard_deadline = undefined
                })};
        false ->
            %% Delivered early (timer-wheel granularity, or a test
            %% delivering the message by hand): re-arm for the
            %% remainder, deadline unchanged.
            _ = cancel_timer(Ref),
            Delay = max(0, Deadline - Now),
            {keep_state, State#state{
                early_keys_discard_timer = start_timer(Delay, early_keys_discard_timeout)
            }}
    end;
handle_common_event(info, {timeout, _StaleRef, early_keys_discard_timeout}, _StateName, State) ->
    %% Stale disposal timer (ref doesn't match)
    {keep_state, State};
%% RFC 9001 Section 6.5: the three-PTO window for the previous key
%% generation closed (or claims to - the deadline is re-checked). The
%% old read keys and everything derived for them go; recv_first_pn
%% describes the current generation and stays until the next update.
handle_common_event(
    info,
    {timeout, Ref, prev_keys_retire_timeout},
    _StateName,
    #state{prev_keys_retire_timer = Ref} = State
) when
    Ref =/= undefined andalso is_integer(State#state.prev_keys_retire_deadline)
->
    Now = erlang:monotonic_time(millisecond),
    Deadline = State#state.prev_keys_retire_deadline,
    case Now >= Deadline of
        true ->
            {keep_state, retire_prev_keys(State)};
        false ->
            %% Delivered early: re-arm for the remainder, deadline
            %% unchanged.
            _ = cancel_timer(Ref),
            Delay = max(0, Deadline - Now),
            {keep_state, State#state{
                prev_keys_retire_timer = start_timer(Delay, prev_keys_retire_timeout)
            }}
    end;
handle_common_event(info, {timeout, _StaleRef, prev_keys_retire_timeout}, _StateName, State) ->
    %% Stale retirement timer (ref doesn't match, or no deadline armed)
    {keep_state, State};
%% One fullsweep once the post-handshake traffic (tickets, HANDSHAKE_DONE)
%% has settled, so that a connection with hibernate_after => infinity does
%% not keep the handshake garbage for its lifetime.
handle_common_event({timeout, settle_gc}, collect, _StateName, State) ->
    {keep_state, State, [hibernate]};
%% RFC 9000 Section 10.1: a handshake still running at its deadline is closed, silently if idle.
handle_common_event({timeout, handshake_deadline}, expired, StateName, State) when
    StateName =:= idle orelse StateName =:= handshaking
->
    Reason =
        case idle_expired(State) of
            true -> idle_timeout;
            false -> handshake_timeout
        end,
    emit_qlog_state_change(StateName, draining, State),
    {next_state, draining, flush_event(initiate_close(Reason, State), event)};
handle_common_event(
    info, {timeout, Ref, idle_timeout}, StateName, #state{idle_timer = Ref} = State
) when
    Ref =/= undefined andalso StateName =/= draining andalso StateName =/= closed
->
    case idle_expired(State) of
        true ->
            %% Genuine idle timeout - initiate close
            NewState = initiate_close(idle_timeout, State#state{idle_timer = undefined}),
            {next_state, draining, NewState};
        false ->
            %% Spurious timeout (activity occurred) - reset timer
            {keep_state, set_idle_timer(State#state{idle_timer = undefined})}
    end;
handle_common_event(info, {timeout, _StaleRef, idle_timeout}, _StateName, State) ->
    %% Ignore stale idle timer (ref doesn't match or wrong state)
    {keep_state, State};
handle_common_event(
    info, {timeout, Ref, keep_alive_timeout}, connected, #state{keep_alive_timer = Ref} = State
) when
    Ref =/= undefined
->
    Now = erlang:monotonic_time(millisecond),
    Interval = (State#state.cfg)#conn_cfg.keep_alive_interval,
    %% The answer to the last PING moved last_activity a round trip past
    %% the arm, so a comparison with the full interval fires twice for
    %% every PING.
    case (Now - State#state.last_activity) < Interval - Interval div 8 of
        true ->
            %% Activity since the timer was armed: re-arm for the remainder,
            %% no PING needed.
            {keep_state,
                set_keep_alive_timer(set_idle_timer(State#state{keep_alive_timer = undefined}))};
        false ->
            %% Idle for the interval: send a PING, then wait an interval
            %% before the next one.
            %%
            %% The re-arm must count from now, not from last_activity:
            %% last_activity only moves on the FIRST ack-eliciting packet
            %% sent since the last receive (RFC 9000 §10.1), so on a
            %% connection whose peer stays quiet every later PING leaves it
            %% untouched. Deriving the delay from it then yields
            %% max(0, past + interval - now) = 0, the timer fires straight
            %% back, and the connection spins sending PINGs at timer-wheel
            %% rate (measured: ~930/s per connection, 46k/s across 50 idle
            %% connections) until the peer happens to send something.
            State1 = send_keep_alive_ping(State#state{keep_alive_timer = undefined}),
            State2 = set_idle_timer(flush_event(State1, event)),
            {keep_state, arm_keep_alive_timer(State2, keep_alive_period(State2))}
    end;
handle_common_event(info, {timeout, _StaleRef, keep_alive_timeout}, _StateName, State) ->
    %% Ignore stale keep-alive timer (ref doesn't match or wrong state)
    {keep_state, State};
%% Handle socket going passive ({active, N} exhausted)
%% Re-enable socket to continue receiving packets
handle_common_event(
    info,
    {udp_passive, Socket},
    _StateName,
    #state{socket = Socket, cfg = #conn_cfg{role = client, active_n = N}} = State
) ->
    client_rearm_active(State, N),
    {keep_state, State};
handle_common_event(info, {udp_passive, _Socket}, _StateName, State) ->
    %% Server connections or different socket - ignore
    {keep_state, State};
%% Dedicated client receiver died. Without it the socket-backend
%% client is deaf; close instead of sitting idle until max_idle_timeout.
handle_common_event(
    info,
    {'EXIT', Pid, Reason},
    _StateName,
    #state{client_receiver = Pid, owner = Owner, cfg = #conn_cfg{role = client}} = State
) when Reason =/= normal andalso Reason =/= shutdown ->
    Owner ! {quic, self(), {closed, {receiver_exit, Reason}}},
    {stop, {shutdown, {receiver_exit, Reason}}, State};
%% Owner process gone. Tear down so a connection that is not linked to its
%% owner doesn't stay up delivering into a dead mailbox.
handle_common_event(
    info,
    {'DOWN', Mon, process, _Pid, _Reason},
    _StateName,
    #state{owner_mon = Mon} = State
) ->
    {stop, {shutdown, owner_down}, State};
%% The listener's shared sender went away: flush direct from now on.
handle_common_event(
    info,
    {'DOWN', Mon, process, _Pid, _Reason},
    _StateName,
    #state{socket_state = SS} = State
) ->
    case quic_socket:sender_down(SS, Mon) of
        {ok, SS1} -> {keep_state, State#state{socket_state = SS1}};
        false -> {keep_state, State}
    end;
handle_common_event(info, {'EXIT', _Pid, _Reason}, _StateName, State) ->
    %% EXIT signals are handled in terminate/3 callback
    %% Just ignore here - the process will terminate anyway if it's from parent
    {keep_state, State};
%% An async send can arrive before the state machine reaches `connected':
%% the owner is told the connection is up a flight before the handshake
%% concludes, so this is an ordinary race rather than misuse. Queue it the
%% way the synchronous handshaking-state clause does, to be flushed by
%% send_pending_data/2 on entering `connected'. Falling through to the
%% catch-all below would discard it, and send_data_async cannot retry.
handle_common_event(
    cast,
    {send_data_async, StreamId, Data, Fin},
    StateName,
    #state{pending_data = Pending} = State
) ->
    case length(Pending) >= ?MAX_PENDING_DATA_ENTRIES of
        true ->
            ?LOG_WARNING(
                #{
                    what => async_send_dropped_pending_limit,
                    state => StateName,
                    stream_id => StreamId
                },
                ?QUIC_LOG_META
            ),
            {keep_state, State};
        false ->
            {keep_state, State#state{pending_data = Pending ++ [{StreamId, Data, Fin}]}}
    end;
%% Return error for unhandled calls to prevent timeout
handle_common_event({call, From}, _Request, StateName, State) ->
    {keep_state, State, [{reply, From, {error, {invalid_state, StateName}}}]};
handle_common_event(_EventType, _EventContent, _StateName, State) ->
    {keep_state, State}.

%%====================================================================
%% Internal Functions - TLS Handshake
%%====================================================================

%% Send ClientHello in an Initial packet
send_client_hello(State) ->
    #state{
        max_data_local = MaxData,
        max_streams_bidi_local = MaxStreamsBidi,
        max_streams_uni_local = MaxStreamsUni,
        cfg = #conn_cfg{
            scid = SCID,
            alpn_list = AlpnList,
            max_stream_data_bidi_local = MaxStreamDataBidiLocal,
            max_stream_data_bidi_remote = MaxStreamDataBidiRemote,
            max_stream_data_uni = MaxStreamDataUni,
            max_datagram_frame_size_local = MaxDatagramSize
        },
        hs = #hs{
            server_name = ServerName,
            ticket_store = TicketStore
        }
    } = State,

    %% Look up session ticket for resumption — but skip if the caller
    %% supplied an external PSK; build_client_hello/1 will raise
    %% {bad_opts, psk_conflict} if both end up in Opts.
    SessionTicket =
        case (State#state.cfg)#conn_cfg.external_psk of
            undefined ->
                case quic_ticket:lookup_ticket(ServerName, TicketStore) of
                    {ok, Ticket} -> Ticket;
                    error -> undefined
                end;
            _ ->
                undefined
        end,

    %% Build transport parameters
    TransportParams0 = #{
        initial_scid => SCID,
        initial_max_data => MaxData,
        initial_max_stream_data_bidi_local => MaxStreamDataBidiLocal,
        initial_max_stream_data_bidi_remote => MaxStreamDataBidiRemote,
        initial_max_stream_data_uni => MaxStreamDataUni,
        initial_max_streams_bidi => MaxStreamsBidi,
        initial_max_streams_uni => MaxStreamsUni,
        max_idle_timeout => (State#state.cfg)#conn_cfg.idle_timeout,
        active_connection_id_limit => local_active_limit(State),
        max_udp_payload_size => advertised_max_udp_payload_size(State),
        %% RFC 9368: the versions we would also accept; the server may
        %% switch the connection to one of them.
        version_information =>
            {State#state.version, (State#state.cfg)#conn_cfg.supported_versions}
    },
    %% Add max_datagram_frame_size if datagrams are enabled (RFC 9221)
    TransportParams1 =
        case MaxDatagramSize of
            0 -> TransportParams0;
            _ -> TransportParams0#{max_datagram_frame_size => MaxDatagramSize}
        end,
    %% Add reset_stream_at if enabled (draft-ietf-quic-reliable-stream-reset-11 Section 3)
    TransportParams =
        with_min_ack_delay(
            case (State#state.cfg)#conn_cfg.reset_stream_at_enabled of
                false -> TransportParams1;
                true -> TransportParams1#{reset_stream_at => true}
            end
        ),

    %% Build ClientHello (with or without PSK for resumption / external).
    %% session_ticket and external_psk are mutually exclusive; build_client_hello/1
    %% raises {bad_opts, psk_conflict} if both are present.
    Groups = (State#state.cfg)#conn_cfg.tls_groups,
    ClientHelloOpts0 = #{
        server_name => ServerName,
        alpn => AlpnList,
        transport_params => TransportParams,
        session_ticket => SessionTicket,
        groups => Groups,
        ciphers => (State#state.cfg)#conn_cfg.cipher_preference,
        %% Kept for a HelloRetryRequest that leaves the key share as it is.
        key_pair => quic_crypto:generate_key_pair(hd(Groups))
    },
    ClientHelloOpts1 =
        case (State#state.cfg)#conn_cfg.tls_sig_algs of
            undefined -> ClientHelloOpts0;
            SigAlgs -> ClientHelloOpts0#{signature_algs => SigAlgs}
        end,
    ClientHelloOpts =
        case (State#state.cfg)#conn_cfg.external_psk of
            undefined -> ClientHelloOpts1;
            Ext -> ClientHelloOpts1#{external_psk => Ext}
        end,
    {ClientHello, PrivKey, ClientRandom} = quic_tls:build_client_hello(ClientHelloOpts),

    %% Update transcript
    Transcript = ClientHello,

    %% Derive early keys if we have a session ticket that allows 0-RTT
    EarlyKeys =
        case SessionTicket of
            #session_ticket{
                max_early_data = TicketMaxEarly,
                cipher = Cipher,
                resumption_secret = ResSecret,
                transport_params = Remembered
            } when TicketMaxEarly > 0, is_map(Remembered) ->
                %% Derive PSK and early secret
                PSK = quic_ticket:derive_psk(ResSecret, SessionTicket),
                EarlySecret = quic_crypto:derive_early_secret(Cipher, PSK),
                %% Derive client early traffic secret from ClientHello hash
                ClientHelloHash = quic_crypto:transcript_hash(Cipher, Transcript),
                EarlyTrafficSecret = quic_crypto:derive_client_early_traffic_secret(
                    Cipher, EarlySecret, ClientHelloHash
                ),
                %% Derive traffic keys
                {Key, IV, HP} = quic_keys:derive_keys(
                    EarlyTrafficSecret, Cipher, State#state.version
                ),
                Keys = #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher},
                {Keys, EarlySecret};
            _ ->
                undefined
        end,

    %% Encrypt and send the ClientHello, chunked across Initial packets
    %% when it exceeds one datagram (hybrid ML-KEM key share).
    State0 = State#state{
        hs = (State#state.hs)#hs{
            tls_private_key = PrivKey,
            tls_transcript = Transcript,
            tls_ch1_random = ClientRandom,
            tls_ch1_opts = ClientHelloOpts,
            initial_tx_off = byte_size(ClientHello),
            early_keys = EarlyKeys,
            max_early_data =
                case SessionTicket of
                    undefined -> 0;
                    #session_ticket{max_early_data = MaxEarly} -> MaxEarly
                end
        }
    },
    send_client_hello_flight(ClientHello, with_remembered_params(SessionTicket, State0)).

send_client_hello_flight(ClientHello, State) ->
    NewState = send_initial_crypto(ClientHello, 0, State),

    %% Event-driven flush: flush batch and timers after sending ClientHello
    %% Critical for handshake - must send immediately
    FlushedState = flush_event(NewState, event),

    %% Enable socket for receiving (use {active, N} for better throughput)
    client_rearm_active(FlushedState, (FlushedState#state.cfg)#conn_cfg.active_n),

    FlushedState.

%% RFC 9000 Section 7.4.1: 0-RTT data is bound by the transport
%% parameters the server sent on the connection that issued the ticket.
with_remembered_params(
    #session_ticket{transport_params = Remembered}, #state{hs = #hs{early_keys = {_, _}}} = State
) ->
    apply_peer_transport_params_internal(Remembered, State);
with_remembered_params(_Ticket, State) ->
    State.

%% The name checked against the server certificate: `server_name', else
%% the host, an address included (RFC 9525 Section 6.4). An address,
%% bracketed or not, becomes its plain text form; quic_tls keeps it out
%% of SNI.
-spec client_server_name(binary() | string() | inet:ip_address(), map()) -> binary().
client_server_name(Host, Opts) ->
    case maps:get(server_name, Opts, undefined) of
        undefined -> reference_name(Host);
        SN when is_binary(SN); is_list(SN) -> reference_name(SN);
        SN -> SN
    end.

reference_name(IP) when is_tuple(IP) ->
    list_to_binary(inet:ntoa(IP));
reference_name(Name) ->
    case quic_cert:host_address(Name) of
        {ok, IP} -> list_to_binary(inet:ntoa(IP));
        error when is_binary(Name) -> Name;
        error -> list_to_binary(Name)
    end.

offered_ticket(undefined, _ServerName, _AlpnList, _Ciphers) ->
    undefined;
offered_ticket(Ticket, ServerName, AlpnList, Ciphers) ->
    case resumable(Ticket, ServerName, AlpnList, Ciphers) of
        true ->
            Ticket;
        false ->
            ?LOG_DEBUG(#{what => session_ticket_not_offered}, ?QUIC_LOG_META),
            undefined
    end.

%% RFC 9846 Section 4.7.1: the same server name, an offered ALPN and an
%% offered suite with the ticket's hash, while the server's authentication
%% holds.
-spec resumable(term(), binary(), [binary()], [atom()]) -> boolean().
resumable(
    #session_ticket{server_name = ServerName, alpn = Alpn, cipher = Cipher} = Ticket,
    ServerName,
    AlpnList,
    Ciphers
) ->
    Hash = quic_crypto:cipher_to_hash(Cipher),
    quic_ticket:is_authenticated(Ticket) andalso
        ((Alpn =:= undefined) orelse lists:member(Alpn, AlpnList)) andalso
        lists:any(fun(C) -> quic_crypto:cipher_to_hash(C) =:= Hash end, Ciphers);
resumable(_Ticket, _ServerName, _AlpnList, _Ciphers) ->
    false.

%% 0-RTT data is protected with the cipher of the connection that got
%% the ticket. When that cipher is no longer one this connection
%% allows, the ticket still resumes, under a suite of the same hash,
%% but carries no early data.
ticket_for_ciphers(#session_ticket{cipher = Cipher} = Ticket, Ciphers) ->
    case lists:member(Cipher, Ciphers) of
        true -> Ticket;
        false -> Ticket#session_ticket{max_early_data = 0}
    end;
ticket_for_ciphers(undefined, _Ciphers) ->
    undefined.

%% A resumed handshake carries no certificate, so a ticket stands in
%% for the authentication of the connection that got it. When the
%% server is to be verified, it is offered only under the same trust
%% anchors.
ticket_for_trust(#session_ticket{} = Ticket, unverified) ->
    Ticket;
ticket_for_trust(#session_ticket{verified_by = Trust} = Ticket, Trust) ->
    Ticket;
ticket_for_trust(_Ticket, _Trust) ->
    undefined.

%% What a connection with these options checks the server against, as
%% recorded in the tickets it receives.
ticket_trust(Opts) ->
    case normalize_verify(maps:get(verify, Opts, true)) of
        false -> unverified;
        true -> trust_digest(maps:get(cacerts, Opts, undefined))
    end.

trust_digest(undefined) -> system;
trust_digest(CaCerts) -> crypto:hash(sha256, term_to_binary(lists:usort(CaCerts))).

connection_trust(#state{cfg = #conn_cfg{verify = false}}) -> unverified;
%% An external PSK authenticated the server, not a certificate.
connection_trust(#state{cfg = #conn_cfg{external_psk = Psk}}) when Psk =/= undefined -> unverified;
connection_trust(#state{cfg = #conn_cfg{cacerts = CaCerts}}) -> trust_digest(CaCerts).

%% A ticket stored before the record got its last fields.
upgrade_ticket(Ticket) when is_tuple(Ticket), element(1, Ticket) =:= session_ticket ->
    Missing = record_info(size, session_ticket) - tuple_size(Ticket),
    case Missing >= 1 andalso Missing =< 4 of
        true -> list_to_tuple(tuple_to_list(Ticket) ++ lists:duplicate(Missing, undefined));
        false -> Ticket
    end;
upgrade_ticket(Ticket) ->
    Ticket.

%% draft-ietf-quic-ack-frequency-14 Section 3: min_ack_delay announces we
%% take ACK_FREQUENCY and IMMEDIATE_ACK.
with_min_ack_delay(TP) ->
    TP#{min_ack_delay => ?MIN_ACK_DELAY_US}.

%% What a ticket keeps of the server's transport parameters: all the
%% client processes, except those Section 7.4.1 takes from the new
%% handshake.
-spec remembered_transport_params(map()) -> map().
remembered_transport_params(TransportParams) ->
    maps:with(
        [
            max_idle_timeout,
            max_udp_payload_size,
            initial_max_data,
            initial_max_stream_data_bidi_local,
            initial_max_stream_data_bidi_remote,
            initial_max_stream_data_uni,
            initial_max_streams_bidi,
            initial_max_streams_uni,
            disable_active_migration,
            active_connection_id_limit,
            reset_stream_at
        ],
        TransportParams
    ).

%% The server's default preference list lives in quic_crypto, which
%% knows whether this CPU has AES instructions.
default_cipher_preference() ->
    quic_crypto:default_cipher_preference().

%%====================================================================
%% PSK validation and the session ticket store (RFC 9001 Section 4.6)
%%
%% The ticket store is the listener's ETS table, so these functions are
%% side-effecting where the negotiation helpers above are pure.
%%====================================================================

%% A ticket resumes only on the listener that issued it, for the server
%% name, ALPN and hash it was issued under (RFC 9846 Sections 4.3.11 and
%% 4.7.1). It is taken once its binder checks out, so of two handshakes
%% presenting it only one resumes (RFC 9001 Section 9.2).
resume_ticket(_Identity, _Binder, _Cipher, _Hello, _Info, #state{
    cfg = #conn_cfg{ticket_table = undefined}
}) ->
    error;
resume_ticket(
    Identity, Binder, Cipher, Hello, Info, #state{cfg = #conn_cfg{ticket_table = Tab}} = State
) ->
    case quic_ticket:lookup_issued(Tab, Identity) of
        {ok, Ticket} ->
            case ticket_matches(Ticket, Cipher, Info, State) of
                true -> check_resumption_binder(Identity, Ticket, Binder, Cipher, Hello, Info, Tab);
                false -> error
            end;
        error ->
            error
    end.

%% A ticket resumes in psk_dhe_ke only, so the client has to allow that
%% mode (RFC 9846 Section 4.3.9), and only while the authentication it
%% stands in for holds (Section 4.7.1).
ticket_matches(
    #session_ticket{server_name = SNI, alpn = ALPN, cipher = Issued} = Ticket, Cipher, Info, State
) ->
    ClientALPN = maps:get(alpn_protocols, Info, []),
    quic_ticket:is_authenticated(Ticket) andalso
        lists:member(psk_dhe_ke, maps:get(psk_key_exchange_modes, Info, [])) andalso
        (SNI =:= sni_or_empty(maps:get(server_name, Info, undefined))) andalso
        (ALPN =:=
            quic_tls_negotiation:negotiate_alpn(ClientALPN, (State#state.cfg)#conn_cfg.alpn_list)) andalso
        (quic_crypto:cipher_to_hash(Issued) =:= quic_crypto:cipher_to_hash(Cipher)).

%% Hello is {the transcript before this ClientHello, the ClientHello}.
check_resumption_binder(Identity, Ticket, Binder, Cipher, {Prefix, Msg}, Info, Tab) ->
    ResumptionSecret = Ticket#session_ticket.resumption_secret,
    PSK = quic_ticket:derive_psk(ResumptionSecret, Ticket),
    Binders = maps:get(psk_binders, Info, undefined),
    case quic_tls:verify_resumption_binder(PSK, Cipher, Prefix, Msg, Binders, Binder) of
        true ->
            case quic_ticket:take_issued(Tab, Identity) of
                {ok, _} -> {ok, PSK, Ticket};
                error -> error
            end;
        false ->
            bad_binder
    end.

sni_or_empty(undefined) -> <<>>;
sni_or_empty(Name) -> Name.

%%====================================================================
%% TLS handshake, continued: server flight and session tickets
%%====================================================================

%% Server: Send ServerHello in Initial packet. Uses the tracked
%% Initial CRYPTO offset (non-zero only after a HelloRetryRequest).
send_server_hello(ServerHelloMsg, State) ->
    Off = (State#state.hs)#hs.initial_tx_off,
    State1 = State#state{
        hs = (State#state.hs)#hs{initial_tx_off = Off + byte_size(ServerHelloMsg)}
    },
    %% Chunk across Initial packets: a hybrid ServerHello Initial is
    %% ~1225 bytes and no longer fits one datagram.
    NewState = send_initial_crypto(ServerHelloMsg, Off, State1),
    NewState.

%% Server: Send EncryptedExtensions, Certificate, CertificateVerify, Finished
%% @private
%% Client-side check of the server's PSK selection (RFC 9846 §4.3.11).
%% If the client offered an external_psk, the server MUST select it;
%% any other ServerHello outcome (cert path, no PSK extension,
%% identity index out of range) aborts the connection. Without this
%% check a server with `verify => false` could silently fall back to
%% an unauthenticated cert path while the client believed it was on
%% the PSK path.
%%
%% Mode is the one the ServerHello used: psk_ke without a key_share,
%% psk_dhe_ke with one. A selection the client could not have asked for
%% is an illegal_parameter (RFC 9846 Section 4.3.11).
validate_client_psk_selection(undefined, _Mode, #state{cfg = #conn_cfg{external_psk = undefined}}) ->
    %% Neither side wants PSK — standard handshake.
    {ok, undefined};
validate_client_psk_selection(undefined, _Mode, #state{cfg = #conn_cfg{external_psk = _Offered}}) ->
    %% Client offered, server didn't select.
    {error, server_did_not_select_psk};
validate_client_psk_selection(
    Idx,
    Mode,
    #state{
        cfg = #conn_cfg{external_psk = undefined},
        hs = #hs{
            server_name = ServerName,
            ticket_store = TicketStore
        }
    }
) ->
    %% No external PSK was offered, so the server must have selected the
    %% resumption ticket we offered, which only allows psk_dhe_ke.
    case quic_ticket:lookup_ticket(ServerName, TicketStore) of
        {ok, #session_ticket{} = Ticket} when Idx =:= 0, Mode =:= psk_dhe_ke ->
            %% Single-identity resumption offer: index 0 is the only valid
            %% choice. Re-derive the PSK the binder/early secret used.
            PSK = quic_ticket:derive_psk(Ticket#session_ticket.resumption_secret, Ticket),
            {ok, #{
                identity => Ticket#session_ticket.ticket,
                secret => PSK,
                mode => psk_dhe_ke,
                authenticated_until => quic_ticket:authenticated_until(Ticket)
            }};
        _ ->
            {error, illegal_parameter}
    end;
validate_client_psk_selection(Idx, Mode, #state{cfg = #conn_cfg{external_psk = {Identity, Secret}}}) ->
    validate_client_psk_selection(Idx, Mode, Identity, Secret, [psk_dhe_ke]);
validate_client_psk_selection(
    Idx, Mode, #state{cfg = #conn_cfg{external_psk = {Identity, Secret, Modes}}}
) ->
    validate_client_psk_selection(Idx, Mode, Identity, Secret, Modes).

validate_client_psk_selection(0, Mode, Identity, Secret, Modes) ->
    %% Single-identity offer: index 0 is the only valid choice.
    case lists:member(Mode, Modes) of
        true -> {ok, #{identity => Identity, secret => Secret, mode => Mode}};
        false -> {error, illegal_parameter}
    end;
validate_client_psk_selection(_Idx, _Mode, _Identity, _Secret, _Modes) ->
    {error, illegal_parameter}.

psk_authenticated_until(#{authenticated_until := Until}) -> Until;
psk_authenticated_until(_ExternalPskOrNone) -> undefined.

%% @private
%% Notify the connection owner of a handshake failure so quic:connect/4
%% callers see {error, Reason} rather than a silent stall.
notify_owner(Msg, #state{owner = Owner}) when is_pid(Owner) ->
    try
        Owner ! {quic, self(), Msg},
        ok
    catch
        _:_ -> ok
    end;
notify_owner(_Msg, _State) ->
    ok.

%% Building our own flight is local work, so a failure in it is ours,
%% such as a key from an sni_callback that cannot sign. Left to the packet
%% loop it would be taken for a malformed datagram from the peer and
%% dropped, and the client would wait out its timeout without an answer.
%% Fail the handshake with internal_error (RFC 9846 Section 6.2) instead.
%% exit is left alone, as in the packet loop: it is how the handshake
%% aborts on purpose.
server_handshake_flight(Cipher, TranscriptHash, State) ->
    try
        send_server_handshake_flight(Cipher, TranscriptHash, State)
    catch
        Class:Reason:Stack when Class =:= error; Class =:= throw ->
            ?LOG_ERROR(
                #{
                    what => server_handshake_flight_failed,
                    class => Class,
                    reason => quic_redact:error_tag(Reason),
                    stacktrace => quic_redact:stack(Stack)
                },
                ?QUIC_LOG_META
            ),
            send_tls_alert(?TLS_ALERT_INTERNAL_ERROR, <<"internal error">>, State)
    end.

%% @doc Whether Key can authenticate as Cert: sign a CertificateVerify as a
%% handshake does and check the certificate's public key accepts the
%% signature. This catches a key in a form the signer does not take and a
%% key that belongs to another certificate, both of which would otherwise
%% fail every handshake that presents the certificate.
-spec check_signing_key(binary(), term()) -> ok | {error, term()}.
check_signing_key(Cert, Key) ->
    Hash = crypto:hash(sha256, <<"quic server key check">>),
    Code = hd(compatible_sig_schemes_codes(Key)),
    try quic_tls:build_certificate_verify(Code, Key, Hash) of
        <<_Type, _Len:24, Body/binary>> ->
            case quic_tls:verify_certificate_verify(Body, Cert, Hash, server) of
                true -> ok;
                false -> {error, signature_not_accepted_by_certificate}
            end
    catch
        _:Reason -> {error, {cannot_sign, Reason}}
    end.

%% @doc Whether the `cert' and `key' in Opts can authenticate as Role, the
%% error naming the side whose key is at fault. Opts without both have
%% nothing to check here.
-spec check_credentials(server | client, map()) -> ok | {error, term()}.
check_credentials(Role, #{cert := Cert, key := Key}) when Cert =/= undefined, Key =/= undefined ->
    case check_signing_key(Cert, Key) of
        ok -> ok;
        {error, Reason} when Role =:= server -> {error, {invalid_server_key, Reason}};
        {error, Reason} -> {error, {invalid_client_key, Reason}}
    end;
check_credentials(_Role, _Opts) ->
    ok.

send_server_handshake_flight(Cipher, _TranscriptHashAfterSH, State) ->
    #state{
        alpn = ALPN,
        max_data_local = MaxData,
        max_streams_bidi_local = MaxStreamsBidi,
        max_streams_uni_local = MaxStreamsUni,
        cfg = #conn_cfg{
            scid = SCID,
            verify = Verify,
            max_stream_data_bidi_local = MaxStreamDataBidiLocal,
            max_stream_data_bidi_remote = MaxStreamDataBidiRemote,
            max_stream_data_uni = MaxStreamDataUni,
            max_datagram_frame_size_local = MaxDatagramSize
        },
        hs = #hs{
            server_cert = Cert,
            server_cert_chain = CertChain,
            server_private_key = PrivateKey,
            tls_transcript = Transcript,
            server_hs_secret = ServerHsSecret,
            handshake_secret = HandshakeSecret
        }
    } = State,

    %% Build transport parameters
    TransportParams0 = #{
        %% RFC 9000 §7.3: server MUST send this
        original_dcid => (State#state.cfg)#conn_cfg.original_dcid,
        initial_scid => SCID,
        initial_max_data => MaxData,
        initial_max_stream_data_bidi_local => MaxStreamDataBidiLocal,
        initial_max_stream_data_bidi_remote => MaxStreamDataBidiRemote,
        initial_max_stream_data_uni => MaxStreamDataUni,
        initial_max_streams_bidi => MaxStreamsBidi,
        initial_max_streams_uni => MaxStreamsUni,
        max_idle_timeout => (State#state.cfg)#conn_cfg.idle_timeout,
        active_connection_id_limit => local_active_limit(State),
        max_udp_payload_size => advertised_max_udp_payload_size(State)
    },
    %% Add max_datagram_frame_size if datagrams are enabled (RFC 9221)
    TransportParams1 =
        case MaxDatagramSize of
            0 -> TransportParams0;
            _ -> TransportParams0#{max_datagram_frame_size => MaxDatagramSize}
        end,
    %% Add reset_stream_at if enabled (draft-ietf-quic-reliable-stream-reset-11 Section 3)
    TransportParams2 =
        with_min_ack_delay(
            case (State#state.cfg)#conn_cfg.reset_stream_at_enabled of
                false -> TransportParams1;
                true -> TransportParams1#{reset_stream_at => true}
            end
        ),
    %% Add preferred_address if configured (RFC 9000 Section 9.6)
    %% Server MUST NOT send preferred_address if disable_active_migration is set
    TransportParams3 =
        case (State#state.cfg)#conn_cfg.server_preferred_address of
            #preferred_address{} = PA ->
                TransportParams2#{preferred_address => PA};
            _ ->
                TransportParams2
        end,

    %% RFC 9000 §7.3: if this server issued a Retry for this client,
    %% echo the Retry's SCID in retry_source_connection_id so the
    %% client can verify the full handshake against the Retry it saw.
    TransportParams3b =
        case (State#state.cfg)#conn_cfg.retry_scid_for_tp of
            undefined -> TransportParams3;
            RetrySCIDTP -> TransportParams3#{retry_scid => RetrySCIDTP}
        end,
    %% RFC 9368: echo the negotiated version and our acceptable set.
    TransportParams4 = TransportParams3b#{
        version_information =>
            {State#state.version, (State#state.cfg)#conn_cfg.supported_versions}
    },

    %% RFC 9000 §10.3: advertise a stateless_reset_token bound to our initial
    %% SCID, so the peer can recognise a stateless reset for this connection if
    %% we later lose its state (e.g. after a restart) and reply with a reset
    %% derived from the same server-wide secret + CID. Only sent when a secret
    %% is configured.
    TransportParams =
        case (State#state.cfg)#conn_cfg.stateless_reset_secret of
            undefined ->
                TransportParams4;
            _ ->
                TransportParams4#{
                    stateless_reset_token => generate_stateless_reset_token(SCID, State)
                }
        end,

    %% Build EncryptedExtensions
    EncExtMsg = quic_tls:build_encrypted_extensions(#{
        alpn => ALPN,
        transport_params => TransportParams,
        early_data => (State#state.hs)#hs.early_data_accepted
    }),

    %% PSK handshakes (RFC 9846 §4.4.2, §4.5.1) skip CertificateRequest / Certificate /
    %% CertificateVerify entirely. Cert path runs only when no PSK was
    %% selected for this handshake.
    {CertReqMsg, CertMsg, CertVerifyMsg, Transcript2, TranscriptHashForFinished} =
        case (State#state.hs)#hs.selected_psk of
            undefined ->
                %% Cert path
                CertReq =
                    case Verify of
                        true -> build_cert_request(State);
                        false -> <<>>
                    end,
                AllCerts = [Cert | CertChain],
                Cert0 = quic_tls:build_certificate(<<>>, AllCerts),
                T1 = <<Transcript/binary, EncExtMsg/binary, CertReq/binary, Cert0/binary>>,
                HashForCV = quic_crypto:transcript_hash(Cipher, T1),
                %% Scheme negotiated in do_server_client_hello.
                SigAlg = (State#state.hs)#hs.cert_verify_code,
                CV = quic_tls:build_certificate_verify(SigAlg, PrivateKey, HashForCV),
                T2 = <<T1/binary, CV/binary>>,
                HashForFin = quic_crypto:transcript_hash(Cipher, T2),
                {CertReq, Cert0, CV, T2, HashForFin};
            _Selected ->
                %% PSK path: EncryptedExtensions → Finished (no cert
                %% messages contribute to the transcript).
                TP = <<Transcript/binary, EncExtMsg/binary>>,
                HashForFin = quic_crypto:transcript_hash(Cipher, TP),
                {<<>>, <<>>, <<>>, TP, HashForFin}
        end,

    %% Build server Finished
    ServerFinishedKey = quic_crypto:derive_finished_key(Cipher, ServerHsSecret),
    ServerVerifyData = quic_crypto:compute_finished_verify(
        Cipher, ServerFinishedKey, TranscriptHashForFinished
    ),
    FinishedMsg = quic_tls:build_finished(ServerVerifyData),

    %% Update transcript after server Finished
    Transcript3 = <<Transcript2/binary, FinishedMsg/binary>>,
    TranscriptHashFinal = quic_crypto:transcript_hash(Cipher, Transcript3),

    %% Derive master secret and application keys
    MasterSecret = quic_crypto:derive_master_secret(Cipher, HandshakeSecret),

    ClientAppSecret = quic_crypto:derive_client_app_secret(
        Cipher, MasterSecret, TranscriptHashFinal
    ),
    ServerAppSecret = quic_crypto:derive_server_app_secret(
        Cipher, MasterSecret, TranscriptHashFinal
    ),
    keylog_application((State#state.hs)#hs.tls_ch1_random, ClientAppSecret, ServerAppSecret),

    %% Derive app keys
    {ClientKey, ClientIV, ClientHP} = quic_keys:derive_keys(
        ClientAppSecret, Cipher, State#state.version
    ),
    {ServerKey, ServerIV, ServerHP} = quic_keys:derive_keys(
        ServerAppSecret, Cipher, State#state.version
    ),

    ClientAppKeys = quic_aead_ctx:with_ids(
        #crypto_keys{key = ClientKey, iv = ClientIV, hp = ClientHP, cipher = Cipher}
    ),
    ServerAppKeys = quic_aead_ctx:with_ids(
        #crypto_keys{key = ServerKey, iv = ServerIV, hp = ServerHP, cipher = Cipher}
    ),

    %% Initialize key update state
    KeyState = #key_update_state{
        current_phase = 0,
        current_keys = {ClientAppKeys, ServerAppKeys},
        prev_keys = undefined,
        client_app_secret = ClientAppSecret,
        server_app_secret = ServerAppSecret,
        update_state = idle
    },

    %% Combine all messages into the handshake CRYPTO payload.
    %% Include CertificateRequest if verify is enabled.
    HandshakePayload =
        <<EncExtMsg/binary, CertReqMsg/binary, CertMsg/binary, CertVerifyMsg/binary,
            FinishedMsg/binary>>,

    %% The client sends a Certificate next only if we asked for one; a
    %% resumed (PSK) handshake asks for none (RFC 9846 Section 4.4.2).
    NextTlsState =
        case CertReqMsg of
            <<>> -> ?TLS_AWAITING_CLIENT_FINISHED;
            _ -> ?TLS_AWAITING_CLIENT_CERT
        end,

    %% Update state with transcript and app keys
    State1 = State#state{
        app_keys = {ClientAppKeys, ServerAppKeys},
        key_state = KeyState,
        hs = (State#state.hs)#hs{
            tls_state = NextTlsState,
            tls_transcript = Transcript3,
            master_secret = MasterSecret
        }
    },

    %% Send the flight, segmented so no datagram exceeds the peer's
    %% max_udp_payload_size (issue #134).
    send_handshake_crypto(HandshakePayload, State1).

%% @private Send a handshake CRYPTO payload as one or more packets,
%% each sized to stay within max_udp_payload_size (RFC 9000 §14.1).
%% A single oversized datagram is dropped by strict clients (Chromium),
%% stalling the handshake.
send_handshake_crypto(Payload, State) ->
    Max = handshake_crypto_budget(State),
    lists:foldl(
        fun({Offset, Chunk}, AccState) ->
            Frame = quic_frame:encode({crypto, Offset, Chunk}),
            send_handshake_packet(Frame, [{crypto, Offset, Chunk}], AccState)
        end,
        State,
        chunk_crypto(Payload, 0, first_chunk_budget(Max, State), Max)
    ).

%% The first chunk fills what the open datagram has left, so the flight
%% starts beside the ServerHello rather than in a datagram of its own.
first_chunk_budget(Max, #state{hs = #hs{dgram = {_, _, Size, _}}}) when
    Size > 0, Max - Size >= 64
->
    Max - Size;
first_chunk_budget(Max, _State) ->
    Max.

%% @private Conservative per-chunk CRYPTO data budget for a Handshake
%% packet. The ceiling is the QUIC baseline (1200): PMTU is unvalidated
%% mid-handshake and every peer's max_udp_payload_size is >= 1200, so
%% 1200 is universally safe. Overhead covers the long header, packet
%% number, AEAD tag and CRYPTO frame header (generous varints).
handshake_crypto_budget(#state{dcid = DCID, cfg = #conn_cfg{scid = SCID}} = State) ->
    PeerMax = maps:get(
        max_udp_payload_size,
        State#state.transport_params,
        ?DEFAULT_MAX_UDP_PAYLOAD_SIZE
    ),
    Ceiling = min(PeerMax, ?DEFAULT_MAX_UDP_PAYLOAD_SIZE),
    Overhead =
        %% long header: first byte + version + DCID len/bytes + SCID len/bytes
        1 + 4 + 1 + byte_size(DCID) + 1 + byte_size(SCID) +
            %% length varint + packet number + AEAD tag
            2 + 4 + 16 +
            %% CRYPTO frame header: type + offset varint + length varint
            1 + 8 + 4,
    max(1, Ceiling - Overhead).

%% @private Split a handshake CRYPTO payload into {Offset, Chunk}
%% pieces, each Chunk =< Max, with contiguous offsets from Offset.
%% The concatenation of the chunks equals the original payload.
chunk_crypto(Payload, Offset, Max) ->
    chunk_crypto(Payload, Offset, Max, Max).

chunk_crypto(<<>>, _Offset, _First, _Max) ->
    [];
chunk_crypto(Payload, Offset, First, Max) ->
    Take = min(byte_size(Payload), First),
    <<Chunk:Take/binary, Rest/binary>> = Payload,
    [{Offset, Chunk} | chunk_crypto(Rest, Offset + Take, Max, Max)].

%% @private Send an Initial-level CRYPTO payload (ClientHello,
%% ServerHello, or a HelloRetryRequest CH2) as one or more Initial
%% packets, each sized to stay within the 1200-byte pre-PMTU limit
%% (RFC 9000 §14.1). A hybrid ML-KEM ClientHello is ~1360 bytes and no
%% longer fits one datagram; a single oversized Initial is dropped on
%% paths with an MTU below ~1470 (PPPoE, WireGuard, mobile).
send_initial_crypto(Payload, Offset0, State0) ->
    {AckBin, Ack, State} = initial_ack(State0),
    Max = max(1, initial_crypto_budget(State) - byte_size(AckBin)),
    [{Offset1, Chunk1} | Chunks] = chunk_crypto(Payload, Offset0, Max),
    First = {crypto, Offset1, Chunk1},
    State1 = send_initial_packet(
        <<AckBin/binary, (quic_frame:encode(First))/binary>>, Ack ++ [First], State
    ),
    lists:foldl(
        fun({Offset, Chunk}, AccState) ->
            Decoded = {crypto, Offset, Chunk},
            send_initial_packet(quic_frame:encode(Decoded), [Decoded], AccState)
        end,
        State1,
        Chunks
    ).

initial_ack(#state{hs = #hs{pn_initial = #pn_space{ack_ranges = []}}} = State) ->
    {<<>>, [], State};
initial_ack(#state{hs = #hs{pn_initial = #pn_space{ack_ranges = Ranges}} = HS} = State) ->
    {
        quic_ack:build_ack_frame(Ranges),
        [{ack, Ranges, 0, undefined}],
        bump_ack_sent(State#state{hs = HS#hs{initial_ack_sent = Ranges}})
    }.

%% @private Conservative per-chunk CRYPTO data budget for an Initial
%% packet. Mirrors handshake_crypto_budget/1 but includes the Retry
%% token field, which Initial packets carry (RFC 9000 §17.2.2). Each
%% Initial packet is separately padded to 1200 bytes downstream, so
%% the budget bounds the pre-padding size and keeps every datagram
%% within the universally safe 1200-byte ceiling.
initial_crypto_budget(
    #state{dcid = DCID, cfg = #conn_cfg{scid = SCID}, hs = #hs{retry_token = Token}} = State
) ->
    PeerMax = maps:get(
        max_udp_payload_size,
        State#state.transport_params,
        ?DEFAULT_MAX_UDP_PAYLOAD_SIZE
    ),
    Ceiling = min(PeerMax, ?DEFAULT_MAX_UDP_PAYLOAD_SIZE),
    Overhead =
        %% long header: first byte + version + DCID len/bytes + SCID len/bytes
        1 + 4 + 1 + byte_size(DCID) + 1 + byte_size(SCID) +
            %% token length varint + token bytes
            byte_size(quic_varint:encode(byte_size(Token))) + byte_size(Token) +
            %% length varint + packet number + AEAD tag
            2 + 4 + 16 +
            %% CRYPTO frame header: type + offset varint + length varint
            1 + 8 + 4,
    max(1, Ceiling - Overhead).

%% Server: Send HANDSHAKE_DONE frame after receiving client Finished
confirm_handshake(#state{loss_state = undefined} = State) ->
    State;
confirm_handshake(#state{loss_state = LossState} = State) ->
    %% RFC 9001 Section 4.9.2: neither endpoint sends at the Handshake
    %% level once the handshake is confirmed, so anything still tracked
    %% there can never be acknowledged.
    Confirmed = discard_space(handshake, State#state{
        loss_state = quic_loss:on_handshake_confirmed(LossState)
    }),
    quic_aead_ctx:discard((Confirmed#state.hs)#hs.handshake_keys),
    release_handshake_state(Confirmed#state{
        hs = (Confirmed#state.hs)#hs{handshake_keys = undefined}
    }).

%% RFC 9846 Section 7.1: a secret is erased once everything derived from
%% it has been. Nothing reads the transcript, the handshake secrets, the
%% key-exchange private key or the signing key after confirmation; a
%% client first derives the one secret its session tickets need.
release_handshake_state(#state{hs = Hs} = State) ->
    State#state{
        hs = Hs#hs{
            resumption_secret = confirmed_resumption_secret(State),
            tls_transcript = <<>>,
            tls_private_key = undefined,
            handshake_secret = undefined,
            master_secret = undefined,
            server_hs_secret = undefined,
            client_hs_secret = undefined,
            tls_ch1_random = undefined,
            tls_ch1_opts = undefined,
            peer_sig_algs = [],
            server_private_key = undefined
        }
    }.

confirmed_resumption_secret(#state{
    app_keys = {#crypto_keys{cipher = Cipher}, _},
    cfg = #conn_cfg{role = client},
    hs = #hs{
        tls_state = ?TLS_HANDSHAKE_COMPLETE,
        master_secret = MasterSecret,
        tls_transcript = Transcript
    }
}) when is_binary(MasterSecret) ->
    quic_ticket:derive_resumption_secret(
        Cipher, MasterSecret, quic_crypto:transcript_hash(Cipher, Transcript), <<>>
    );
confirmed_resumption_secret(#state{hs = #hs{resumption_secret = Secret}}) ->
    Secret.

%% RFC 9001 Section 4.9.1: the keys go with the packets. Discarding the
%% space alone would leave the connection able to send at a level it must
%% not, and able to decrypt packets it must drop.
discard_initial(State) ->
    State1 = discard_space(initial, State),
    #hs{initial_keys = Keys, initial_keys_alt = Alt} = State1#state.hs,
    quic_aead_ctx:discard(Keys),
    case Alt of
        {_Version, AltKeys} -> quic_aead_ctx:discard(AltKeys);
        undefined -> ok
    end,
    State1#state{hs = (State1#state.hs)#hs{initial_keys = undefined, initial_keys_alt = undefined}}.

%% Accepted 0-RTT data counts toward connection-level flow control
%% (RFC 9000 Section 4.1). The 0-RTT send path counts it in
%% `early_data_sent' only, so it moves to `data_sent' when the last of
%% it has been written: at the 1-RTT key install. Zero when none was
%% sent or the server rejected it.
count_early_data(#state{data_sent = DataSent, hs = #hs{early_data_sent = Early} = Hs} = State) ->
    State#state{data_sent = DataSent + Early, hs = Hs#hs{early_data_sent = 0}}.

%% RFC 9001 Section 4.9.3: a client discards its 0-RTT keys as soon as
%% it installs 1-RTT keys, as they have no use from that moment (0-RTT
%% and 1-RTT share the application packet number space and nothing is
%% sent as 0-RTT afterwards, Section 5.6). Drops every
%% connection-state reference to the keys and the early secret; the
%% immutable binaries are then unreferenced and left to the collector.
%% A no-op when no 0-RTT was offered, so every 1-RTT install can call
%% it.
discard_early_keys(#state{hs = #hs{early_keys = undefined}} = State) ->
    State;
discard_early_keys(#state{hs = #hs{early_keys = {Keys, _Secret}} = Hs} = State) ->
    quic_aead_ctx:discard(Keys),
    State#state{hs = Hs#hs{early_keys = undefined}}.

%% Drop a packet number space from both byte counters at once. They are
%% tracked separately, so subtracting from one and not the other leaves
%% the congestion window charged for packets that no longer exist.
discard_space(_Space, #state{loss_state = undefined} = State) ->
    State;
discard_space(Space, #state{loss_state = LossState, cc_state = CCState} = State) ->
    %% Unconditional, even when the space tracked nothing: RFC 9002
    %% Appendix A.11 resets the probe backoff and re-arms the timer
    %% whenever a space is dropped, and a space with no packets can still
    %% have earned a backoff.
    {NewLossState, Bytes} = quic_loss:discard_space(Space, LossState),
    purge_unsent(Space, State#state{
        loss_state = NewLossState,
        cc_state = discard_cc_bytes(CCState, Bytes),
        pto_dirty = true
    }).

%% Nothing may be sent at a discarded level (RFC 9001 Section 4.9), which
%% includes packets that never left: one held back by the amplification
%% budget, or by the congestion window.
purge_unsent(Space, #state{hs = #hs{pending_hs = Pending}} = State) ->
    State#state{
        hs = (State#state.hs)#hs{
            pending_hs = Pending#{Space => queue:new()},
            pending_hs_bytes = ((State#state.hs)#hs.pending_hs_bytes)#{Space => 0}
        }
    }.

discard_cc_bytes(undefined, _Bytes) -> undefined;
discard_cc_bytes(CCState, Bytes) -> quic_cc:on_packets_discarded(CCState, Bytes).

send_handshake_done(State) ->
    %% HANDSHAKE_DONE is frame type 0x1e with no payload
    send_frame(handshake_done, State).

%% Server: Send NewSessionTicket after handshake completes
%% RFC 9846 Section 4.7.1: Server sends NewSessionTicket in post-handshake message
%% In QUIC, this is sent as a TLS handshake message in a CRYPTO frame
send_new_session_ticket(#state{hs = #hs{selected_psk = #{source := external}}} = State) ->
    %% Suppress NewSessionTicket on external-PSK handshakes (v1
    %% — see docs/PSK.md "v1 limitations"). External-PSK clients
    %% already have a long-lived credential and don't need a
    %% resumption ticket; mixing the two raises a binding question
    %% we don't want to answer right now. A handshake resumed from a
    %% ticket gets a new one: tickets are single-use.
    State;
send_new_session_ticket(#state{hs = #hs{peer_psk_dhe_ke = false}} = State) ->
    State;
send_new_session_ticket(#state{hs = #hs{resumption_secret = undefined}} = State) ->
    %% No resumption secret available - skip sending ticket
    State;
send_new_session_ticket(#state{cfg = #conn_cfg{ticket_table = undefined}} = State) ->
    %% Not started by a listener: nowhere to resume the ticket from.
    State;
send_new_session_ticket(
    #state{
        alpn = ALPN,
        app_keys = {ClientAppKeys, _},
        cfg = #conn_cfg{
            ticket_table = TicketTable
        },
        hs = #hs{
            resumption_secret = ResumptionSecret,
            server_name = ServerName,
            max_early_data = MaxEarlyData,
            peer_cert = PeerCert,
            authenticated_until = Resumed
        }
    } = State
) ->
    %% The cipher is the same at every level; the 1-RTT keys are the ones
    %% still held once the handshake is confirmed.
    Cipher = ClientAppKeys#crypto_keys.cipher,

    %% Create a session ticket
    Ticket0 = quic_ticket:create_ticket(
        case ServerName of
            undefined -> <<"">>;
            Name -> Name
        end,
        ResumptionSecret,
        MaxEarlyData,
        Cipher,
        ALPN
    ),

    %% A ticket issued on a resumed connection ends when the first one did.
    Until =
        case Resumed of
            undefined -> quic_ticket:authentication_end(PeerCert);
            _ -> Resumed
        end,
    case quic_ticket:bind_authentication(Ticket0, Until, PeerCert) of
        {ok, Ticket} ->
            quic_ticket:store_issued(TicketTable, Ticket),
            send_new_session_ticket_message(Ticket, State);
        expired ->
            State
    end.

send_new_session_ticket_message(Ticket, State) ->
    %% Build NewSessionTicket TLS message
    TicketMsg = quic_ticket:build_new_session_ticket(Ticket),

    %% Wrap in TLS handshake message (type 4 = NewSessionTicket)
    TLSMsg = quic_tls:encode_handshake_message(?TLS_NEW_SESSION_TICKET, TicketMsg),

    %% Send in CRYPTO frame (at application level)
    CryptoFrame = {crypto, 0, TLSMsg},
    send_frame(CryptoFrame, State).

%%====================================================================
%% Packet send layer
%%
%% Everything above builds handshake bytes; from here down the module
%% turns frames and payloads into packets on the wire, at all three
%% levels. `send_frame/2' is the entry point most of the module uses.
%%====================================================================

%% RFC 9002 Section 2: a packet is in flight when it is ack-eliciting or
%% carries PADDING, the PADDING that brings an Initial to 1200 bytes
%% included.
-spec packet_flags([term()], boolean()) -> {boolean(), boolean()}.
packet_flags(Frames, Padded) ->
    AckEliciting = quic_ack:contains_ack_eliciting_frames(Frames),
    {AckEliciting, AckEliciting orelse Padded orelse lists:member(padding, Frames)}.

%% RFC 9002 Section 7: a handshake packet in flight, ack-eliciting or
%% padded (Section 2), counts against the congestion window like any other. A refusal holds the frames rather than the
%% encoded packet, so the packet number is not spent and the packet is
%% rebuilt when the window reopens.
%%
%% Probes are exempt (Section 7, "an endpoint MAY send a probe packet
%% when it is blocked"), which is what keeps a blocked connection from
%% deadlocking on its own window.
-spec admit(
    quic_loss:space(), boolean(), non_neg_integer(), iodata(), [term()], #state{}
) ->
    {ok, #state{}} | {deferred, #state{}}.
%% Only a packet holding nothing but ACK frames is not congestion
%% controlled. A padded ACK-only Initial waits like the rest: the window
%% reopens on the peer's acknowledgements, which do not depend on ours.
admit(_Space, false, _Size, _Payload, _Frames, State) ->
    {ok, State};
admit(_Space, _InFlight, _Size, _Payload, _Frames, #state{hs = #hs{hs_probe = true}} = State) ->
    {ok, State};
admit(_Space, _InFlight, _Size, _Payload, _Frames, #state{cc_state = undefined} = State) ->
    {ok, State};
admit(Space, true, Size, Payload, Frames, #state{cc_state = CCState} = State) ->
    case closes(Frames) of
        true -> {ok, State};
        false -> admit_cwnd(Space, quic_cc:send_check(CCState, Size), Payload, Frames, State)
    end.

admit_cwnd(Space, Check, Payload, Frames, State) ->
    case Check of
        {ok, NewCC} ->
            {ok, State#state{cc_state = NewCC}};
        {blocked_cwnd, _Avail} ->
            %% The window reopens on acknowledgement, and something is
            %% in flight while it is shut, so the retry is already
            %% coming.
            {deferred, enqueue_hs(Space, Payload, Frames, State)};
        {blocked_pacing, Delay} ->
            %% Pacing can refuse with nothing in flight, so no
            %% acknowledgement is on its way to drain this: it has to
            %% schedule its own retry.
            {deferred, maybe_set_pacing_timer(Delay, enqueue_hs(Space, Payload, Frames, State))}
    end.

%% A closing endpoint may drop all but what it needs to send
%% CONNECTION_CLOSE (RFC 9000 Section 10.2) and stops reading ACKs, so a
%% full window would never reopen for the close.
closes(Frames) ->
    lists:keymember(connection_close, 1, Frames).

%% A queue, so both ends are cheap: a sustained refusal appends and the
%% drain takes from the head.
%%
%% Nothing queued is ever evicted. CRYPTO is a reliable ordered stream,
%% so dropping a fragment leaves the peer a gap it can never fill and
%% deadlocks the handshake. What we queue is our own flight, bounded by
%% the handshake rather than by anything the peer controls, so the
%% ceiling only catches a local fault and closing is the honest answer
%% to reaching it.
enqueue_hs(Space, Payload, Frames, State) ->
    #state{hs = #hs{pending_hs = Pending, pending_hs_bytes = Bytes}} = State,
    Held = maps:get(Space, Bytes, 0) + iolist_size(Payload),
    case Held > ?MAX_PENDING_HS_BYTES of
        true ->
            ?LOG_ERROR(
                #{what => pending_handshake_overflow, space => Space, bytes => Held},
                ?QUIC_LOG_META
            ),
            close_with_error(
                level_for_close(Space),
                transport,
                ?QUIC_INTERNAL_ERROR,
                0,
                <<"pending handshake queue overflow">>,
                State#state{
                    hs = (State#state.hs)#hs{
                        pending_hs = #{initial => queue:new(), handshake => queue:new()},
                        pending_hs_bytes = #{initial => 0, handshake => 0}
                    }
                }
            );
        false ->
            Queued = maps:get(Space, Pending, queue:new()),
            State#state{
                hs = (State#state.hs)#hs{
                    pending_hs = Pending#{Space => queue:in({Payload, Frames}, Queued)},
                    pending_hs_bytes = Bytes#{Space => Held}
                }
            }
    end.

%% Rebuild and resend what a gate refused, in order.
-spec drain_pending_hs(#state{}) -> #state{}.
drain_pending_hs(State) ->
    case peer_undecided(State) of
        true -> State;
        false -> lists:foldl(fun drain_space/2, State, [initial, handshake])
    end.

%% The handshake packet being read may move the client: what is held goes out
%% once that is decided (peer_decided/1).
peer_undecided(#state{
    cfg = #conn_cfg{role = server},
    hs = #hs{tls_state = TlsState},
    current_packet_source = {_, _} = Source,
    remote_addr = Addr
}) ->
    TlsState =/= ?TLS_HANDSHAKE_COMPLETE andalso Source =/= Addr;
peer_undecided(_State) ->
    false.

drain_space(Space, #state{hs = #hs{pending_hs = Pending}} = State) ->
    Queued = maps:get(Space, Pending, queue:new()),
    case queue:is_empty(Queued) of
        true ->
            State;
        false ->
            %% The queue is held outside the state for the walk, so a
            %% refusal re-enqueues into an empty one and is easy to see.
            %% The byte counter stays as it is and is adjusted per
            %% packet.
            drain_one_by_one(Space, Queued, State#state{
                hs = (State#state.hs)#hs{
                    pending_hs = Pending#{Space => queue:new()}
                }
            })
    end.

%% Stop at the first refusal. The gates do not depend on what is being
%% sent, so a refusal settles everything behind it, and every received
%% datagram runs a drain: pushing the whole queue through the send path
%% would rebuild and protect each packet only to have it refused again,
%% which is CPU a peer could spend for us. Putting the untouched tail
%% back costs the same whatever its length.
drain_one_by_one(Space, Queue, State) ->
    case queue:out(Queue) of
        {empty, _} ->
            State;
        {{value, {Payload, Frames}}, Rest} ->
            %% Uncount it before the attempt: a refusal goes back
            %% through enqueue_hs, which counts it again.
            Bytes = (State#state.hs)#hs.pending_hs_bytes,
            Held = max(0, maps:get(Space, Bytes, 0) - iolist_size(Payload)),
            Sent = send_at_level(
                Space, Payload, Frames, State#state{
                    hs = (State#state.hs)#hs{pending_hs_bytes = Bytes#{Space => Held}}
                }
            ),
            Requeued = maps:get(Space, (Sent#state.hs)#hs.pending_hs, queue:new()),
            case queue:is_empty(Requeued) of
                true ->
                    drain_one_by_one(Space, Rest, Sent);
                false ->
                    Sent#state{
                        hs = (Sent#state.hs)#hs{
                            pending_hs = ((Sent#state.hs)#hs.pending_hs)#{
                                Space => queue:join(Requeued, Rest)
                            }
                        }
                    }
            end
    end.

%% Send an Initial packet.
%%
%% Once the keys for a level are discarded nothing may be sent at it
%% (RFC 9001 Section 4.9.1), so a send that races the discard is dropped
%% rather than crashing. The peer has discarded that space too, so there
%% is nothing left for it to acknowledge.
send_initial_packet(_Payload, _Frames, #state{hs = #hs{initial_keys = undefined}} = State) ->
    State;
send_initial_packet(Payload, Frames, State) ->
    #state{
        dcid = DCID,
        version = Version,
        cfg = #conn_cfg{
            scid = SCID,
            role = Role
        },
        hs = #hs{
            initial_keys = {ClientKeys, ServerKeys},
            pn_initial = PNSpace,
            retry_token = RetryToken
        }
    } = State,

    %% Select correct keys based on role:
    %% - Client sends with ClientKeys
    %% - Server sends with ServerKeys
    EncryptKeys =
        case Role of
            client -> ClientKeys;
            server -> ServerKeys
        end,

    PN = PNSpace#pn_space.next_pn,
    PNLen = send_pn_length(initial, PN, State),

    %% Encode the retry token (RFC 9000 Section 17.2.2)
    %% Token is a variable-length field preceded by a varint length
    TokenLen = byte_size(RetryToken),
    TokenLenEnc = quic_varint:encode(TokenLen),

    %% RFC 9000 Section 14.1: PADDING frames bring the packet to 1200
    %% bytes. Fixed is everything before the Length field, whose varint
    %% is two bytes at this size.
    Fixed = 7 + byte_size(DCID) + byte_size(SCID) + byte_size(TokenLenEnc) + TokenLen,
    HPPayload = pad_for_header_protection(Payload),
    PaddedPayload =
        case pad_initial_in_packet(Role, quic_ack:contains_ack_eliciting_frames(Frames), State) of
            true -> pad_initial_payload(HPPayload, 1200 - Fixed - 2 - PNLen - 16);
            false -> HPPayload
        end,

    %% Build header prefix (without packet number)
    HeaderBody = <<
        Version:32,
        (byte_size(DCID)):8,
        DCID/binary,
        (byte_size(SCID)):8,
        SCID/binary,
        % Token length + token
        TokenLenEnc/binary,
        RetryToken/binary,
        % +16 for AEAD tag
        (quic_varint:encode(iolist_size(PaddedPayload) + PNLen + 16))/binary
    >>,

    %% First byte: long header form/fixed bits, version-specific Initial
    %% type bits, PN length
    FirstByte =
        16#C0 bor (quic_packet:type_to_bits(initial, Version) bsl 4) bor (PNLen - 1),
    HeaderPrefix = <<FirstByte, HeaderBody/binary>>,

    %% Protect packet (encrypt + header protection in single call)
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = EncryptKeys,
    Packet = quic_aead:protect_long_packet(
        Cipher, Key, IV, HP, PN, HeaderPrefix, PaddedPayload
    ),

    Padded = iolist_size(PaddedPayload) > iolist_size(Payload),
    {AckEliciting, InFlight} = packet_flags(Frames, Padded),
    Datagram = initial_datagram(Role, AckEliciting, Packet, State),
    Meta = {initial, PN, byte_size(Packet), Frames, AckEliciting, InFlight},
    case gate(initial, InFlight, byte_size(Packet), Datagram, Payload, Frames, State) of
        {deferred, Deferred} ->
            Deferred;
        {ok, Admitted} ->
            State1 = emit(Datagram, Meta, Admitted),

            %% Emit qlog packet_sent event
            quic_qlog:packet_sent((State#state.cfg)#conn_cfg.qlog_ctx, #{
                packet_type => initial,
                packet_number => PN,
                length => byte_size(Packet)
            }),

            %% Update packet number space and packet counter
            NewPNSpace = PNSpace#pn_space{next_pn = PN + 1},
            bump_packet_sent(byte_size(Packet), State1),
            State1#state{hs = (State1#state.hs)#hs{pn_initial = NewPNSpace}}
    end.

%% Send an Initial ACK packet
send_initial_ack(State) ->
    #state{hs = #hs{pn_initial = PNSpace}} = State,
    case PNSpace#pn_space.ack_ranges of
        [] ->
            % Nothing to ACK
            State;
        Ranges ->
            %% Build ACK frame
            AckFrame = quic_ack:build_ack_frame(Ranges),
            State1 = State#state{hs = (State#state.hs)#hs{initial_ack_sent = Ranges}},
            send_initial_packet(AckFrame, [{ack, Ranges, 0, undefined}], bump_ack_sent(State1))
    end.

%% Send a Handshake ACK packet
send_handshake_ack(State) ->
    #state{hs = #hs{pn_handshake = PNSpace}} = State,
    case PNSpace#pn_space.ack_ranges of
        [] ->
            State;
        Ranges ->
            AckFrame = quic_ack:build_ack_frame(Ranges),
            send_handshake_packet(AckFrame, [{ack, Ranges, 0, undefined}], bump_ack_sent(State))
    end.

%% Send an app-level ACK packet (1-RTT)
%% Coalesces ACK with small pending stream data when possible.
%% Always resets the decimation counter + cancels any armed ack_timer
%% so the next ack-eliciting batch starts a fresh window.
send_app_ack(State) ->
    send_app_ack(State, State#state.recv_pass).

%% Cancel the ACK timer, zero the decimation count, count the ACK and
%% set the receive-pass flag in one record update.
send_app_ack(#state{ack_timer = Ref, pn_app = PNSpace} = State, RecvPass) ->
    cancel_timer(Ref),
    case PNSpace#pn_space.ack_ranges of
        [] ->
            State#state{ack_timer = undefined, ack_elicited_count = 0, recv_pass = RecvPass};
        [_ | _] ->
            AckFrameTuple = quic_ack:ack_frame_for(PNSpace, erlang:monotonic_time(millisecond)),
            bump(?C_ACK_SENT, 1, State),
            maybe_coalesce_ack_with_data(
                AckFrameTuple,
                note_ack_sent(State#state{
                    ack_timer = undefined,
                    ack_elicited_count = 0,
                    recv_pass = RecvPass
                })
            )
    end.

%% Bump the ack_sent counter. Called once per ACK packet that is about
%% to hit the wire (after the ack_ranges non-empty check).
bump_ack_sent(State) ->
    bump(?C_ACK_SENT, 1, State),
    State.

%% Per-connection counters live in a counters array, so bumping one
%% copies nothing.
bump(Ix, N, #state{cfg = #conn_cfg{counters = C}}) ->
    counters:add(C, Ix, N).

%% A QUIC packet of Size bytes was sent: one more packet, and its size.
bump_packet_sent(Size, State) ->
    bump(?C_PACKETS_SENT, 1, State),
    bump(?C_BYTES_SENT, Size, State).

%% Loss detection declared Lost lost, in flight or not (RFC 9002
%% Section 6.1). A packet is counted once, when it is declared; one
%% acknowledged late stays counted.
bump_packets_lost([], _State) ->
    ok;
bump_packets_lost(Lost, State) ->
    bump(?C_PACKETS_LOST, length(Lost), State),
    bump(?C_BYTES_LOST, lists:sum([Sz || #sent_packet{size = Sz} <- Lost]), State).

count(Ix, #state{cfg = #conn_cfg{counters = C}}) ->
    counters:get(C, Ix).

%% Try to coalesce ACK frame with small pending stream data
%% Takes frame tuples (not encoded) to avoid re-decode overhead
maybe_coalesce_ack_with_data(AckFrameTuple, State0) ->
    AckBin = quic_frame:encode(AckFrameTuple),
    case dequeue_small_stream_frame_tuple(byte_size(AckBin), State0) of
        {ok, StreamFrameTuple, State1, CCState} ->
            Payload = [AckBin, quic_frame:encode(StreamFrameTuple)],
            send_app_packet_internal(
                Payload, [AckFrameTuple, StreamFrameTuple], State1, CCState
            );
        {none, State} ->
            %% Flush the pending stream-data batch first: the ACK-only
            %% packet is ~60 bytes and would break GSO uniformity on the
            %% opt-in socket backend (see `quic_socket:gso_batch_uniform/2'),
            %% pushing the whole flush onto `flush_individual'. A
            %% preemptive flush keeps the stream batch uniform and lets
            %% the ACK start a fresh batch that flushes at the next
            %% send-cycle boundary.
            State1 = flush_socket_batch(State),
            send_app_packet_internal(AckBin, [AckFrameTuple], State1)
    end.

%% Dequeue a small stream frame tuple if available (< 500 bytes) and the
%% window has room for it beside an ACK of AckSize bytes. Returns the frame
%% tuple (not encoded) to avoid re-decode overhead.
-define(SMALL_FRAME_THRESHOLD, 500).
dequeue_small_stream_frame_tuple(AckSize, State0) ->
    case next_to_send(State0) of
        {stream_data, StreamId, Offset, Data, Fin, DataSize} when
            DataSize < ?SMALL_FRAME_THRESHOLD
        ->
            %% A queued entry is often one the peer's window has no room
            %% for yet: it rides along only once both windows admit it.
            case check_send_queue_flow_control(StreamId, Offset, DataSize, State0) of
                ok ->
                    Frame = {stream, StreamId, Offset, Data, Fin},
                    Size = AckSize + DataSize + ?MAX_STREAM_FRAME_HEADER,
                    case app_admit(Size, [Frame], State0) of
                        {ok, State, CCState} ->
                            {ok, Frame, take_small_stream_entry(State), CCState};
                        {blocked, State} ->
                            {none, State}
                    end;
                {blocked, _} ->
                    {none, State0}
            end;
        _ ->
            {none, State0}
    end.

take_small_stream_entry(State) ->
    %% The counters are settled as send_waiting_entry/1 does, data_sent and
    %% the FIN included; otherwise send_queue_bytes leaks until it crosses
    %% ?MAX_SEND_QUEUE_BYTES.
    {{stream_data, StreamId, Offset, _Data, Fin, DataSize}, State1} = take_waiting(State),
    NewState = count_sent(StreamId, Offset + DataSize, State1#state{
        send_queue_version = State1#state.send_queue_version + 1
    }),
    fin_sent_if(Fin, StreamId, NewState).

fin_sent_if(true, StreamId, State) -> mark_fin_sent(StreamId, State);
fin_sent_if(false, _StreamId, State) -> State.

%% Send a Handshake packet
send_handshake_packet(_Payload, _Frames, #state{hs = #hs{handshake_keys = undefined}} = State) ->
    State;
%% RFC 9001 Section 4.9.1: a client discards its Initial keys when it
%% first sends a Handshake packet, an ACK-only one included, so its probes
%% move to the Handshake space. The server's trigger is receiving one: it
%% still has a ServerHello to retransmit at the Initial level.
send_handshake_packet(
    Payload,
    Frames,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{initial_keys = InitialKeys}} = State
) when InitialKeys =/= undefined ->
    send_handshake_packet(Payload, Frames, discard_initial(State));
send_handshake_packet(Payload, [{crypto, Offset, Data}] = Frames, State) when
    byte_size(Data) > ?MIN_CRYPTO_SPLIT_BYTES
->
    case split_handshake_crypto_for_amp(Offset, Data, State) of
        {split, Head, Tail} ->
            HeadFrame = {crypto, Offset, Head},
            TailFrame = {crypto, Offset + byte_size(Head), Tail},
            State1 = send_handshake_packet_fit(
                quic_frame:encode(HeadFrame), [HeadFrame], State
            ),
            case State1#state.close_reason of
                undefined ->
                    enqueue_hs(handshake, quic_frame:encode(TailFrame), [TailFrame], State1);
                _ ->
                    State1
            end;
        fit ->
            send_handshake_packet_fit(Payload, Frames, State)
    end;
send_handshake_packet(Payload, Frames, State) ->
    send_handshake_packet_fit(Payload, Frames, State).

%% When an unvalidated server's anti-amplification budget (RFC 9000 §8.1)
%% leaves less room than a queued or outgoing Handshake CRYPTO chunk,
%% split out the prefix that fits so small Handshake packets from the
%% client keep a long certificate chain moving instead of stalling.
split_handshake_crypto_for_amp(
    Offset,
    Data,
    #state{
        dcid = DCID,
        cfg = #conn_cfg{role = server, scid = SCID},
        hs = #hs{pn_handshake = PNSpace, dgram = Dgram, pending_hs = Pending}
    } = State
) ->
    case {amp_room(State), queue:is_empty(maps:get(handshake, Pending, queue:new()))} of
        {Room, true} when is_integer(Room) ->
            PNLen = send_pn_length(handshake, PNSpace#pn_space.next_pn, State),
            DataLen = byte_size(Data),
            OffLen = byte_size(quic_varint:encode(Offset)),
            FrameLen = 1 + OffLen + byte_size(quic_varint:encode(DataLen)) + DataLen,
            PaddedLen = max(4, FrameLen),
            HeaderBase = 7 + byte_size(DCID) + byte_size(SCID),
            FullSize =
                HeaderBase + byte_size(quic_varint:encode(PaddedLen + PNLen + 16)) +
                    PNLen + PaddedLen + 16,
            FullCost = handshake_dgram_cost(FullSize, Dgram),
            case FullCost =< Room of
                true ->
                    fit;
                false ->
                    FreeInOpen =
                        case Dgram of
                            {_, _, Size, true} when Size > 0, Size < 1200 -> 1200 - Size;
                            _ -> 0
                        end,
                    PeerMax = maps:get(
                        max_udp_payload_size,
                        State#state.transport_params,
                        ?DEFAULT_MAX_UDP_PAYLOAD_SIZE
                    ),
                    Avail = min(max(Room, FreeInOpen), min(PeerMax, ?DEFAULT_MAX_UDP_PAYLOAD_SIZE)),
                    %% Worst-case overhead for a split chunk <= 1200 bytes
                    %% (2-byte packet length varint, 2-byte CRYPTO length varint).
                    Overhead = HeaderBase + 2 + PNLen + 16 + 1 + OffLen + 2,
                    Take = min(DataLen - 1, Avail - Overhead),
                    case Take >= ?MIN_CRYPTO_SPLIT_BYTES of
                        true ->
                            <<Head:Take/binary, Tail/binary>> = Data,
                            {split, Head, Tail};
                        false ->
                            fit
                    end
            end;
        _ ->
            fit
    end;
split_handshake_crypto_for_amp(_Offset, _Data, _State) ->
    fit.

handshake_dgram_cost(Size, undefined) ->
    Size;
handshake_dgram_cost(New, {_, _, Size, Pad0}) when Size =:= 0; Size + New > 1200 ->
    _ = Pad0,
    New;
handshake_dgram_cost(_New, {_, _, _Size, true}) ->
    0;
handshake_dgram_cost(New, {_, _, _Size, false}) ->
    New.

send_handshake_packet_fit(Payload, Frames, State) ->
    #state{
        dcid = DCID,
        version = Version,
        cfg = #conn_cfg{
            scid = SCID,
            role = Role
        },
        hs = #hs{
            handshake_keys = {ClientKeys, ServerKeys},
            pn_handshake = PNSpace
        }
    } = State,

    %% Select correct keys based on role
    EncryptKeys =
        case Role of
            client -> ClientKeys;
            server -> ServerKeys
        end,

    PN = PNSpace#pn_space.next_pn,
    PNLen = send_pn_length(handshake, PN, State),

    %% First byte for Handshake: 1110 0000 | (PNLen - 1)
    FirstByte =
        16#C0 bor (quic_packet:type_to_bits(handshake, Version) bsl 4) bor (PNLen - 1),

    %% Pad payload if needed for header protection sampling
    PaddedPayload = pad_for_header_protection(Payload),

    %% Build header prefix (length includes PN + encrypted payload + AEAD tag)
    HeaderBody = <<
        Version:32,
        (byte_size(DCID)):8,
        DCID/binary,
        (byte_size(SCID)):8,
        SCID/binary,
        (quic_varint:encode(iolist_size(PaddedPayload) + PNLen + 16))/binary
    >>,
    HeaderPrefix = <<FirstByte, HeaderBody/binary>>,

    %% Protect packet (encrypt + header protection in single call)
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = EncryptKeys,
    Packet = quic_aead:protect_long_packet(
        Cipher, Key, IV, HP, PN, HeaderPrefix, PaddedPayload
    ),
    Padded = iolist_size(PaddedPayload) > iolist_size(Payload),
    {AckEliciting, InFlight} = packet_flags(Frames, Padded),
    Meta = {handshake, PN, byte_size(Packet), Frames, AckEliciting, InFlight},
    Datagram = long_datagram(handshake, Packet, false, State),
    case gate(handshake, InFlight, byte_size(Packet), Datagram, Payload, Frames, State) of
        {deferred, Deferred} ->
            Deferred;
        {ok, Admitted} ->
            State1 = emit(Datagram, Meta, Admitted),

            %% Emit qlog packet_sent event
            quic_qlog:packet_sent((State#state.cfg)#conn_cfg.qlog_ctx, #{
                packet_type => handshake,
                packet_number => PN,
                length => byte_size(Packet)
            }),

            %% Update PN space and packet counter
            NewPNSpace = PNSpace#pn_space{next_pn = PN + 1},
            bump_packet_sent(byte_size(Packet), State1),
            State1#state{hs = (State1#state.hs)#hs{pn_handshake = NewPNSpace}}
    end.

%% Send a 1-RTT (application) packet with a single frame (avoid encode/decode roundtrip)
%% This is the preferred send function - encodes once and passes frame for loss tracking
send_frame(Frame, #state{hold_pass_frames = true, pass_frames = Held} = State) ->
    State#state{pass_frames = [Frame | Held]};
send_frame(Frame, State) ->
    Payload = quic_frame:encode(Frame),
    send_app_packet_internal(Payload, [Frame], State).

%% Send a 1-RTT (application) packet with pre-encoded binary payload
%% Decodes the payload to extract frame info for loss tracking
%% Note: Prefer send_frame/2 when frame tuple is available
%% Send a 1-RTT packet with explicit frames list for retransmission tracking
%% Coalescing front end: within a drained send batch, small app
%% packets accumulate and are emitted as one multi-frame packet.
%% Everything downstream (packet build, loss tracking, retransmit,
%% counters) already handles a frames list per packet, so only the
%% emission point changes. A payload larger than the remaining budget
%% flushes the pending packet first; coalescing off means the old
%% one-packet-per-call behaviour, byte for byte.
send_app_packet_internal(Payload, Frames, State) ->
    case app_admit(erlang:iolist_size(Payload), Frames, State) of
        {ok, State1, CCState} -> send_app_packet_internal(Payload, Frames, State1, CCState);
        {blocked, State1} -> hold_frames(Frames, State1)
    end.

%% RFC 9002 Section 7: an ack-eliciting packet goes out only if the window
%% and the pacer have room for it, unless it is a PTO probe (Section 7.5).
%% The only padded 1-RTT packet that is not ack-eliciting is a short
%% CONNECTION_CLOSE, which is exempt like the handshake ones (closes/1).
app_admit(Size, Frames, State) ->
    case quic_ack:contains_ack_eliciting_frames(Frames) of
        true -> admit_in_flight(Size, State);
        false -> {ok, State, State#state.cc_state}
    end.

admit_in_flight(_Size, #state{hs = #hs{hs_probe = true}, cc_state = CCState} = State) ->
    {ok, State, CCState};
admit_in_flight(_Size, #state{cc_state = undefined} = State) ->
    {ok, State, undefined};
%% Held control frames go first, so nothing overtakes them.
admit_in_flight(_Size, #state{ctrl_queue = {Held, _}} = State) when Held > 0 ->
    {blocked, State};
admit_in_flight(Size, State) ->
    admit_window(Size, State).

admit_window(Size, State0) ->
    #state{cc_state = CCState, cfg = #conn_cfg{pacing_enabled = Pacing}} =
        State = settle_pending(Size, State0),
    case cc_check(CCState, Size + ?PACKET_OVERHEAD, Pacing) of
        {ok, NewCCState} -> {ok, State, NewCCState};
        {blocked_cwnd, _Avail} -> {blocked, State};
        {blocked_pacing, Delay} -> {blocked, maybe_set_pacing_timer(Delay, State)}
    end.

cc_check(CCState, Size, true) -> quic_cc:send_check(CCState, Size);
cc_check(CCState, Size, false) -> cwnd_only_check(CCState, Size).

%% Stream data waits behind held control frames.
stream_check(_CCState, _Size, _Pacing, #state{ctrl_queue = {Held, _}}) when Held > 0 ->
    {blocked_cwnd, 0};
stream_check(CCState, Size, Pacing, _State) ->
    cc_check(CCState, Size, Pacing).

%% The pending coalesced packet is not in flight yet: when a send of Size
%% payload bytes would overflow it, or not fit the window beside it, the
%% pending packet goes out first so the check sees its bytes.
settle_pending(Size, #state{coalesce = true, pend_size = PS, cc_state = CCState} = State) when
    PS > 0
->
    Overflow = (PS + Size > get_max_stream_data_per_packet(State)),
    case Overflow orelse (not quic_cc:can_send(CCState, PS + Size + ?PACKET_OVERHEAD)) of
        true -> flush_pending_packet(State);
        false -> State
    end;
settle_pending(_Size, State) ->
    State.

%% Frames of a packet the window refused: stream data goes back to the send
%% queue (its credit is already spent), control frames to the control queue.
%% ACK, PADDING, CONNECTION_CLOSE and DATAGRAM are not resent.
hold_frames(Frames, State) ->
    {Streams, Ctrl} = lists:partition(fun is_stream_frame/1, Frames),
    %% Each stream entry goes in front of the queue, so the last goes first.
    lists:foldl(fun hold_frame/2, lists:foldr(fun hold_frame/2, State, Streams), Ctrl).

is_stream_frame({stream, _, _, _, _}) -> true;
is_stream_frame(_) -> false.

hold_frame({stream, StreamId, Offset, Data, Fin}, State) ->
    enqueue_retransmit_stream(StreamId, Offset, Data, Fin, State);
hold_frame(Frame, #state{ctrl_queue = {_, Q}} = State) when
    Frame =:= ping; Frame =:= immediate_ack
->
    %% One pending is enough to elicit the acknowledgement.
    case queue:member(Frame, Q) of
        true -> State;
        false -> enqueue_ctrl(Frame, State)
    end;
%% Not sent yet, so not a repeat: the one PATH_RESPONSE still goes out.
%% Only the two latest are held, at the head of the queue.
hold_frame({path_response, _} = Frame, #state{ctrl_queue = {Held, Q}} = State) ->
    case queue:out(Q) of
        {{value, {path_response, _}}, Q1} ->
            case queue:out(Q1) of
                {{value, {path_response, _} = Second}, Q2} ->
                    State#state{ctrl_queue = {Held, queue:in_r(Second, queue:in_r(Frame, Q2))}};
                _ ->
                    enqueue_ctrl(Frame, fun in_second/2, State)
            end;
        _ ->
            enqueue_ctrl(Frame, fun queue:in_r/2, State)
    end;
hold_frame(Frame, State) ->
    case quic_loss:retransmittable_frames([Frame]) of
        [] -> State;
        [_] -> enqueue_ctrl(Frame, State)
    end.

enqueue_ctrl(Frame, State) ->
    enqueue_ctrl(Frame, fun queue:in/2, State).

enqueue_ctrl(_Frame, _In, #state{close_reason = Reason} = State) when Reason =/= undefined ->
    State;
%% A full queue closes the connection only if dropping the superseded
%% frames (RFC 9000 Section 13.3) and the repeated ones does not free a
%% quarter of it.
enqueue_ctrl(Frame, In, #state{ctrl_queue = {Held, Q}} = State) when Held >= ?MAX_CTRL_QUEUE ->
    Kept = lists:uniq([F || F <- queue:to_list(Q), is_current_limit(F, State)]),
    case length(Kept) of
        N when N =< ?MAX_CTRL_QUEUE - ?MAX_CTRL_QUEUE div 4 ->
            enqueue_ctrl(Frame, In, State#state{ctrl_queue = {N, queue:from_list(Kept)}});
        _ ->
            ctrl_queue_overflow(State)
    end;
enqueue_ctrl(Frame, In, #state{ctrl_queue = {Held, Q}} = State) ->
    State#state{ctrl_queue = {Held + 1, In(Frame, Q)}}.

in_second(Frame, Q) ->
    {{value, First}, Q1} = queue:out(Q),
    queue:in_r(First, queue:in_r(Frame, Q1)).

ctrl_queue_overflow(#state{ctrl_queue = {Held, _}} = State) ->
    ?LOG_ERROR(#{what => control_queue_overflow, frames => Held}, ?QUIC_LOG_META),
    close_with_error(
        app,
        transport,
        ?QUIC_INTERNAL_ERROR,
        0,
        <<"control frame queue overflow">>,
        State#state{ctrl_queue = {0, queue:new()}}
    ).

%% Send the held control frames, oldest first, stopping at the first packet
%% the window refuses; it and everything behind it stay held, in order.
%% A limit a newer one has replaced is dropped (RFC 9000 Section 13.3).
flush_ctrl_queue(#state{ctrl_queue = {0, _}} = State) ->
    State;
flush_ctrl_queue(#state{app_keys = undefined} = State) ->
    State;
flush_ctrl_queue(#state{hs = #hs{hs_probe = false}, cc_state = CCState} = State) when
    CCState =/= undefined
->
    case quic_cc:can_send(CCState, ?PACKET_OVERHEAD + 1) of
        true -> send_ctrl_packets(State);
        false -> State
    end;
flush_ctrl_queue(State) ->
    send_ctrl_packets(State).

send_ctrl_packets(#state{ctrl_queue = {Held, Q}} = State0) ->
    Max = get_max_stream_data_per_packet(State0),
    case take_ctrl_packet(Q, Held, Max, 0, [], [], State0) of
        {[], _Payload, _Size, Left} ->
            State0#state{ctrl_queue = Left};
        {Frames, Payload, Size, Left} ->
            case admit_held(Size, State0#state{ctrl_queue = Left}) of
                {ok, State1, CCState} ->
                    send_ctrl_packets(
                        send_app_packet_internal(Payload, Frames, State1, CCState)
                    );
                {blocked, #state{ctrl_queue = {Held1, Q1}} = State1} ->
                    State1#state{
                        ctrl_queue = {
                            Held1 + length(Frames), lists:foldr(fun queue:in_r/2, Q1, Frames)
                        }
                    }
            end
    end.

%% The current frames at the head of the queue that fit one packet, each
%% once; a frame larger than that gets a packet of its own.
take_ctrl_packet(Q, Held, Max, Size, Frames, Payload, State) ->
    case queue:out(Q) of
        {empty, _} ->
            {lists:reverse(Frames), lists:reverse(Payload), Size, {Held, Q}};
        {{value, F}, Q1} ->
            case is_current_limit(F, State) andalso not lists:member(F, Frames) of
                false ->
                    take_ctrl_packet(Q1, Held - 1, Max, Size, Frames, Payload, State);
                true ->
                    Bin = iolist_to_binary(quic_frame:encode(F)),
                    case Frames =/= [] andalso Size + byte_size(Bin) > Max of
                        true ->
                            {lists:reverse(Frames), lists:reverse(Payload), Size, {Held, Q}};
                        false ->
                            take_ctrl_packet(
                                Q1,
                                Held - 1,
                                Max,
                                Size + byte_size(Bin),
                                [F | Frames],
                                [Bin | Payload],
                                State
                            )
                    end
            end
    end.

%% admit_in_flight/2 for the held control frames themselves.
admit_held(_Size, #state{hs = #hs{hs_probe = true}, cc_state = CCState} = State) ->
    {ok, State, CCState};
admit_held(_Size, #state{cc_state = undefined} = State) ->
    {ok, State, undefined};
admit_held(Size, State) ->
    admit_window(Size, State).

%% The window may have opened: held control frames go before stream data.
send_held(#state{app_keys = undefined} = State) ->
    State;
send_held(State) ->
    case flush_ctrl_queue(State) of
        #state{ctrl_queue = {0, _}} = State1 -> process_send_queue(State1);
        State1 -> State1
    end.

%% CCState is the congestion state the caller already charged for this
%% packet, stored with the rest of the update instead of a copy of its own.
send_app_packet_internal(Payload, Frames, #state{coalesce = true} = State, CCState) ->
    #state{pend_payload = PP, pend_frames = PF, pend_size = PS} = State,
    Size = erlang:iolist_size(Payload),
    Budget = get_max_stream_data_per_packet(State),
    case PS > 0 andalso PS + Size > Budget of
        true ->
            State1 = flush_pending_packet(State#state{cc_state = CCState}),
            State1#state{
                pend_payload = [Payload],
                pend_frames = lists:reverse(Frames),
                pend_size = Size
            };
        false ->
            State#state{
                pend_payload = [Payload | PP],
                pend_frames = lists:reverse(Frames, PF),
                pend_size = PS + Size,
                cc_state = CCState
            }
    end;
send_app_packet_internal(Payload, Frames, State, CCState) ->
    send_app_packet_now(Payload, Frames, State, keep, CCState).

%% Drain consecutive send requests already sitting in the mailbox and
%% process them as one batch with coalescing enabled, so frames from
%% concurrent senders share packets (issue #201). Only send messages
%% are drained; everything else keeps its ordinary ordering. A lone
%% send has nothing to share a packet with and skips coalescing.
coalesced_sends(Acc0, State0) ->
    Sends = drain_send_msgs(Acc0, 63),
    Coalesce = (tl(Sends) =/= []),
    {RevReplies, State1} =
        lists:foldl(
            fun({Tag, Sid, Data, Fin}, {Rs, S}) ->
                case do_send_data(Sid, Data, Fin, S, send_admission(Tag)) of
                    {ok, S2} ->
                        {[{Tag, ok} | Rs], S2};
                    {error, send_queue_full} ->
                        bump(?C_SEND_QUEUE_FULL_REFUSALS, 1, S),
                        {[{Tag, {error, send_queue_full}} | Rs], S};
                    {error, Reason} ->
                        {[{Tag, {error, Reason}} | Rs], S}
                end
            end,
            {[], start_coalescing(Coalesce, State0)},
            Sends
        ),
    State2 = end_coalescing(Coalesce, State1),
    FlushedState = flush_event(State2, event),
    Replies = [{reply, F, R} || {F, R} <- lists:reverse(RevReplies), F =/= async],
    {keep_state, FlushedState, Replies}.

%% An async send has no caller to hand send_queue_full back to.
send_admission(async) -> force;
send_admission(_From) -> check.

drain_send_msgs(Acc, 0) ->
    lists:reverse(Acc);
drain_send_msgs(Acc, N) ->
    receive
        {'$gen_call', From, {send_data, Sid, D, Fin}} ->
            drain_send_msgs([{From, Sid, D, Fin} | Acc], N - 1);
        {'$gen_cast', {send_data_async, Sid, D, Fin}} ->
            drain_send_msgs([{async, Sid, D, Fin} | Acc], N - 1)
    after 0 ->
        lists:reverse(Acc)
    end.

%% Datagram sends waiting in the mailbox share packets the same way.
coalesced_datagrams(Acc0, State0) ->
    Sends = drain_datagram_msgs(Acc0, 63),
    Coalesce = (tl(Sends) =/= []),
    {RevReplies, State1} =
        lists:foldl(
            fun({From, Data}, {Rs, S}) ->
                case do_send_datagram(Data, note_app_limited(S)) of
                    {ok, S1} -> {[{reply, From, ok} | Rs], S1};
                    {error, Reason, S1} -> {[{reply, From, {error, Reason}} | Rs], S1};
                    {error, Reason} -> {[{reply, From, {error, Reason}} | Rs], S}
                end
            end,
            {[], start_coalescing(Coalesce, State0)},
            Sends
        ),
    State2 = end_coalescing(Coalesce, State1),
    {keep_state, flush_event(State2, event), lists:reverse(RevReplies)}.

drain_datagram_msgs(Acc, 0) ->
    lists:reverse(Acc);
drain_datagram_msgs(Acc, N) ->
    receive
        {'$gen_call', From, {send_datagram, Data}} ->
            drain_datagram_msgs([{From, Data} | Acc], N - 1)
    after 0 ->
        lists:reverse(Acc)
    end.

flush_pending_packet(#state{pend_size = 0} = State) ->
    State;
flush_pending_packet(#state{pend_payload = PP, pend_frames = PF} = State) ->
    send_app_packet_now(lists:reverse(PP), lists:reverse(PF), State, clear, State#state.cc_state).

%% Leave a coalescing batch: flush what it accumulated and turn
%% coalescing off in the same update.
start_coalescing(false, State) -> State;
start_coalescing(true, State) -> State#state{coalesce = true}.

end_coalescing(false, State) ->
    State;
end_coalescing(true, #state{pend_size = 0} = State) ->
    State#state{coalesce = false};
end_coalescing(true, #state{pend_payload = PP, pend_frames = PF} = State) ->
    send_app_packet_now(lists:reverse(PP), lists:reverse(PF), State, close, State#state.cc_state).

%% Counts against the per-drain burst budget here rather than in
%% send_app_packet_internal/3: with coalescing on, several sends share
%% one packet, and the budget bounds packets on the wire. `clear' empties
%% the coalescing buffer the payload came from, in the same update;
%% `close' also turns coalescing off.
send_app_packet_now(Payload0, Frames0, State0, Pend, CCState) ->
    State = flush_long_datagram(State0),
    AckEliciting = quic_ack:contains_ack_eliciting_frames(Frames0),
    {Payload1, Frames1} =
        case
            AckEliciting andalso (not lists:member(immediate_ack, Frames0)) andalso
                (probe_immediate_ack(State) orelse
                    flight_end_immediate_ack(erlang:iolist_size(Payload0), false, CCState, State)) andalso
                immediate_ack_fits(Payload0, State)
        of
            true -> {[Payload0, quic_frame:encode(immediate_ack)], Frames0 ++ [immediate_ack]};
            false -> {Payload0, Frames0}
        end,
    {Payload, Frames, AckFields} = piggyback_ack(AckEliciting, Payload1, Frames1, State),
    #state{
        dcid = DCID,
        app_keys = {ClientKeys, ServerKeys},
        pn_app = PNSpace,
        loss_state = LossState,
        cfg = #conn_cfg{
            role = Role
        }
    } = State,

    %% Select correct keys based on role
    EncryptKeys =
        case Role of
            client -> ClientKeys;
            server -> ServerKeys
        end,

    PN = PNSpace#pn_space.next_pn,
    PNLen = send_pn_length(app, PN, State),

    %% Get current key phase for encoding
    KeyPhase = get_current_key_phase(State),

    %% First byte for short header: 01XX XXXX
    %% Bit 5 = spin bit (0), bits 3-4 reserved (0), bit 2 = key phase, bits 0-1 = PN length
    FirstByte = short_header_first_byte(KeyPhase, PNLen, State),

    %% Pad payload if needed for header protection sampling
    PaddedPayload = pad_for_header_protection(Payload),
    %% RFC 9002 Section 2; a PMTU probe's PADDING shows in its frames.
    InFlight =
        AckEliciting orelse (iolist_size(PaddedPayload) > iolist_size(Payload)) orelse
            lists:member(padding, Frames),

    %% Protect packet (encrypt + header protection in single call)
    #crypto_keys{iv = IV, cipher = Cipher} = EncryptKeys,
    Key = quic_aead_ctx:aead_key(EncryptKeys),
    HP = quic_aead_ctx:hp_key(EncryptKeys),
    Packet = quic_aead:protect_short_packet(
        Cipher, Key, IV, HP, PN, FirstByte, DCID, PaddedPayload
    ),
    PacketSize = byte_size(Packet),
    AmpRoom = amp_room(State),
    Hold = must_hold(PacketSize, AmpRoom, State),
    %% A datagram the kernel refuses is tracked as sent, so loss detection resends it.
    NewSocketState =
        case Hold of
            true -> undefined;
            false -> sent_socket_state(do_socket_send(Packet, State), PN, PacketSize)
        end,
    %% Emit qlog packet_sent event (no-op when qlog disabled)
    ?QLOG_EMIT_PACKET_SENT((State#state.cfg)#conn_cfg.qlog_ctx, #{
        packet_type => one_rtt,
        packet_number => PN,
        length => PacketSize,
        frames => Frames
    }),

    %% Single monotonic_time sample shared between loss
    %% tracking and last_activity; saves one BIF call per
    %% packet on the bulk-send hot path.
    Now = erlang:monotonic_time(millisecond),

    %% Track sent packet for loss detection and congestion control.
    NewLossState = quic_loss:on_packet_sent(
        app, LossState, PN, PacketSize, AckEliciting, InFlight, Frames, Now
    ),
    NewCCState =
        case InFlight of
            true -> quic_cc:on_packet_sent(CCState, PacketSize);
            false -> CCState
        end,

    %% Update PN space, counters, socket state and dirty bits in
    %% a single record update to avoid copying #state{} multiple
    %% times per packet on the bulk-send hot path.
    NewPNSpace = PNSpace#pn_space{next_pn = PN + 1},
    EffectiveSocketState =
        case NewSocketState of
            undefined -> State#state.socket_state;
            _ -> NewSocketState
        end,
    %% RFC 9000 §10.1: restart the idle timer (by bumping last_activity)
    %% only on the first ack-eliciting packet sent since we last received
    %% one. Restarting on every send let a peer sending keep-alive PINGs /
    %% PTO retransmits into a black hole hold its own idle timer open
    %% forever; never restarting would spuriously close a reactivated idle
    %% connection before its first ack returns. The flag is cleared on
    %% every receive (update_last_activity/2).
    RestartIdle = AckEliciting andalso (not State#state.ack_eliciting_since_recv),
    NewLastActivity =
        case RestartIdle of
            true -> Now;
            false -> State#state.last_activity
        end,
    {NewKeyState, KeyAction} = count_sealed(State#state.key_state, 1),
    {AckTimer, AckCount} = sent_ack_fields(AckFields, State),
    bump_packet_sent(PacketSize, State),
    {PendPayload, PendFrames, PendSize, Coalesce} =
        case Pend of
            keep ->
                #state{
                    pend_payload = PP, pend_frames = PF, pend_size = PS, coalesce = C
                } = State,
                {PP, PF, PS, C};
            clear ->
                {[], [], 0, State#state.coalesce};
            close ->
                {[], [], 0, false}
        end,
    State1 = State#state{
        pn_app = NewPNSpace,
        cc_state = NewCCState,
        loss_state = NewLossState,
        socket_state = EffectiveSocketState,
        last_activity = NewLastActivity,
        ack_eliciting_since_recv =
            AckEliciting orelse State#state.ack_eliciting_since_recv,
        pto_dirty = true,
        burst_sent = State#state.burst_sent + 1,
        key_state = NewKeyState,
        pend_payload = PendPayload,
        pend_frames = PendFrames,
        pend_size = PendSize,
        coalesce = Coalesce,
        ack_timer = AckTimer,
        ack_elicited_count = AckCount
    },
    State2 =
        case AckFields of
            acked -> note_ack_sent(State1);
            none -> State1
        end,
    after_sealed(KeyAction, note_amp_send(Packet, PacketSize, AmpRoom, Hold, State2)).

%% An ack-eliciting packet carries the pending ACK when it fits the data
%% budget (RFC 9000 §13.2.1 lets an ACK ride on any 1-RTT packet), so an
%% interactive exchange sends no ACK-only packet and needs no ACK timer.
%% `acked' tells the packet update to clear the decimation state.
%% A probe carries it even when nothing is owed: every ACK goes out once,
%% and when that one is lost the probe is the only packet left to tell
%% the peer which of its packets to declare lost.
piggyback_ack(
    true,
    Payload,
    Frames,
    #state{pn_app = #pn_space{ack_ranges = [_ | _]} = PNSpace} = State
) ->
    case ack_due(State) of
        true -> attach_ack(PNSpace, Payload, Frames, State);
        false -> {Payload, Frames, none}
    end;
piggyback_ack(_AckEliciting, Payload, Frames, _State) ->
    {Payload, Frames, none}.

ack_due(#state{ack_elicited_count = Count}) when Count > 0 -> true;
ack_due(#state{ack_timer = Timer}) when Timer =/= undefined -> true;
ack_due(#state{hs = #hs{hs_probe = Probe}}) -> Probe.

attach_ack(PNSpace, Payload, Frames, State) ->
    AckFrame = quic_ack:ack_frame_for(PNSpace, erlang:monotonic_time(millisecond)),
    AckBin = quic_frame:encode(AckFrame),
    case
        erlang:iolist_size(Payload) + byte_size(AckBin) =<
            get_max_stream_data_per_packet(State)
    of
        true -> {[AckBin | Payload], [AckFrame | Frames], acked};
        false -> {Payload, Frames, none}
    end.

%% ACK timer and decimation count after the packet went out.
sent_ack_fields(none, #state{ack_timer = T, ack_elicited_count = C}) ->
    {T, C};
sent_ack_fields(acked, #state{ack_timer = T} = State) ->
    cancel_timer(T),
    bump(?C_ACK_SENT, 1, State),
    {undefined, 0}.

%% The socket state to carry on after a send; a refused datagram is logged.
sent_socket_state({ok, SocketState}, _PN, _Size) ->
    SocketState;
sent_socket_state({error, Reason, ClearedSocketState}, PN, Size) ->
    log_send_failed(Reason, PN, Size),
    ClearedSocketState;
sent_socket_state({error, Reason}, PN, Size) ->
    log_send_failed(Reason, PN, Size),
    undefined.

log_send_failed(Reason, PN, Size) ->
    ?LOG_DEBUG(
        #{what => udp_send_failed, reason => Reason, pn => PN, size => Size}, ?QUIC_LOG_META
    ).

%% RFC 9000 Section 14.1: a server pads only datagrams carrying an
%% ack-eliciting Initial. An ACK-only one at full size would spend an
%% unvalidated peer's amplification budget on nothing.
initial_datagram(server, AckEliciting, Packet, #state{hs = #hs{dgram = {_, _, _, _}}} = State) ->
    long_datagram(initial, Packet, AckEliciting, State);
initial_datagram(server, false, Packet, _State) ->
    Packet;
initial_datagram(_Role, _AckEliciting, Packet, _State) ->
    Packet.

%% Whether an Initial is padded to 1200 bytes with PADDING frames: always
%% for a client, and for a server's ack-eliciting one unless a coalescing
%% pass pads the datagram it shares.
pad_initial_in_packet(client, _AckEliciting, _State) -> true;
pad_initial_in_packet(server, _AckEliciting, #state{hs = #hs{dgram = {_, _, _, _}}}) -> false;
pad_initial_in_packet(server, AckEliciting, _State) -> AckEliciting.

%% Inside a coalescing pass a long-header packet goes into the shared
%% datagram instead of out on its own; Pad says it is an ack-eliciting
%% Initial, which brings the whole datagram to 1200 bytes.
long_datagram(Level, Packet, Pad, #state{hs = #hs{dgram = {_, _, _, _}}}) ->
    {long, Level, Packet, Pad};
long_datagram(_Level, Packet, _Pad, _State) ->
    Packet.

%% Run Fun as one coalescing pass when it can save the server
%% amplification budget, then send whatever datagram it left open.
coalescing_pass(
    Fun,
    #state{cfg = #conn_cfg{role = server}, hs = #hs{address_validated = false, dgram = undefined}} =
        State0
) ->
    State1 = Fun(State0#state{hs = (State0#state.hs)#hs{dgram = {[], [], 0, false}}}),
    State = flush_long_datagram(State1),
    State#state{hs = (State#state.hs)#hs{dgram = undefined}};
coalescing_pass(Fun, State) ->
    Fun(State).

%% Put the open datagram on the wire; the pass stays open.
flush_long_datagram(#state{hs = #hs{dgram = {[], [], _, _}}} = State) ->
    State;
flush_long_datagram(#state{hs = #hs{dgram = {Initials, Handshakes, Size, Pad}} = HS} = State) ->
    Datagram0 = iolist_to_binary([lists:reverse(Initials), lists:reverse(Handshakes)]),
    Datagram =
        case Pad andalso Size < 1200 of
            true -> pad_initial_packet(Datagram0);
            false -> Datagram0
        end,
    State1 = State#state{hs = HS#hs{dgram = {[], [], 0, false}}},
    %% The packets were counted as they were added; the padding goes out too.
    bump(?C_BYTES_SENT, byte_size(Datagram) - byte_size(Datagram0), State1),
    State1#state{socket_state = send_and_take_socket_state(Datagram, State1)};
flush_long_datagram(State) ->
    State.

%% What adding Packet to the open datagram costs against the budget,
%% and whether it opens a new one. Everything already in it is paid for.
long_cost(Packet, Pad, {_, _, Size, Pad0}) ->
    New = byte_size(Packet),
    case Size =:= 0 orelse Size + New > 1200 of
        true ->
            {open, datagram_size(New, Pad)};
        false ->
            {append, datagram_size(Size + New, Pad orelse Pad0) - datagram_size(Size, Pad0)}
    end.

datagram_size(Size, true) -> max(Size, 1200);
datagram_size(Size, false) -> Size.

pad_initial_payload(Payload, Min) ->
    case Min - iolist_size(Payload) of
        PadLen when PadLen > 0 -> [Payload, <<0:PadLen/unit:8>>];
        _ -> Payload
    end.

%% Pad a coalesced datagram to minimum 1200 bytes
pad_initial_packet(Packet) when byte_size(Packet) >= 1200 ->
    Packet;
pad_initial_packet(Packet) ->
    PadLen = 1200 - byte_size(Packet),
    <<Packet/binary, 0:PadLen/unit:8>>.

%% Pad payload if needed for header protection sampling.
%% Header protection requires a 16-byte sample from the encrypted payload.
%% The sample starts at offset max(0, 4 - PNLen) into the ciphertext.
%% With worst-case PNLen=1, we need at least 3 + 16 = 19 bytes of ciphertext.
%% Since AEAD adds a 16-byte tag, plaintext needs to be >= 3 bytes.
%% We pad to 4 bytes to be safe (using PADDING frames which are 0x00).
%% Accepts iodata so the hot stream-send path can avoid flattening the
%% per-chunk payload for frame encoding.
pad_for_header_protection(Payload) ->
    case iolist_size(Payload) of
        N when N >= 4 ->
            Payload;
        N ->
            PadLen = 4 - N,
            [Payload, <<0:PadLen/unit:8>>]
    end.

%% @doc Pad payload for path validation to reach 1200 bytes.
%% RFC 9000 Section 8.2.1: Path validation packets MUST be padded to at least
%% 1200 bytes, unless the path's amplification limit leaves less room.
%% PADDING frames (0x00 bytes) are added to the payload BEFORE AEAD protection.
-spec pad_for_path_validation(binary(), binary(), 1..4, non_neg_integer() | infinity) -> binary().
pad_for_path_validation(Payload, DCID, PNLen, Room) ->
    HeaderSize = 1 + byte_size(DCID) + PNLen,
    AEADTagSize = 16,
    MinPacketSize = min(1200, Room),
    CurrentSize = HeaderSize + byte_size(Payload) + AEADTagSize,
    case CurrentSize >= MinPacketSize of
        true ->
            Payload;
        false ->
            PadLen = MinPacketSize - CurrentSize,
            %% PADDING frames are 0x00 bytes - add them to the payload
            PaddingFrames = binary:copy(<<0>>, PadLen),
            <<Payload/binary, PaddingFrames/binary>>
    end.

%%====================================================================
%% Internal Functions - Frame Classification (RFC 9000 Section 9.1)
%%====================================================================

%% @doc Check if a frame is a probing frame.
%% RFC 9000 Section 9.1: Probing frames are PATH_CHALLENGE, PATH_RESPONSE,
%% NEW_CONNECTION_ID, and PADDING. Only non-probing frames trigger migration.
-spec is_probing_frame(term()) -> boolean().
is_probing_frame(padding) -> true;
is_probing_frame({padding, _}) -> true;
is_probing_frame({path_challenge, _}) -> true;
is_probing_frame({path_response, _}) -> true;
is_probing_frame({new_connection_id, _, _, _, _}) -> true;
is_probing_frame(_) -> false.

%% @doc Check if a list of frames contains any non-probing frame.
%% RFC 9000 Section 9.1: Only packets containing non-probing frames trigger migration.
-spec contains_non_probing_frame([term()]) -> boolean().
contains_non_probing_frame([]) ->
    false;
contains_non_probing_frame([Frame | Rest]) ->
    case is_probing_frame(Frame) of
        true -> contains_non_probing_frame(Rest);
        false -> true
    end.

%%====================================================================
%% Internal Functions - Packet Processing
%%====================================================================

%% Handle incoming packet (may be coalesced with multiple QUIC packets)
handle_packet(Data, State) ->
    %% RFC 9000 §8.1: count every received byte toward the
    %% anti-amplification budget, then retry any flight a gate held back,
    %% which the fresh budget (or address validation) may now let out.
    State1 = amp_account_recv(byte_size(Data), State),
    coalescing_pass(
        fun(S0) ->
            S1 = handle_packet_loop(Data, S0),
            send_blocked(S1)
        end,
        State1
    ).

%% A server still in its handshake follows the client to the address the
%% datagram came from before the flights held back by the amplification
%% limit go out, so they go to where the client is now.
handle_packet(RemoteAddr, Data, State0) ->
    Size = byte_size(Data),
    State1 = account_path_recv(
        RemoteAddr, undefined, Size, amp_account_from(RemoteAddr, Size, State0)
    ),
    State2 = coalescing_pass(
        fun(S) ->
            S0 = with_pass_dcid(Data, S),
            S1 = handle_packet_loop(Data, S0),
            S2 = peer_decided(
                note_hs_dcid(RemoteAddr, S0, follow_handshake_peer(RemoteAddr, Size, S0, S1))
            ),
            send_blocked(challenge_completed(S0, S2))
        end,
        hold_owner_events(RemoteAddr, State1)
    ),
    release_owner_events(tell_peer_address(State0#state.remote_addr, State2)).

%% What the limit on the client's address held back, as far as what arrived
%% allows: the handshake first, then 1-RTT datagrams.
send_blocked(State) ->
    release_held(drain_pending_hs(State)).

peer_decided(State) ->
    State#state{current_packet_source = undefined}.

%% A PATH_CHALLENGE is answered where it came from (RFC 9000 Section 8.2.2).
from_source(RemoteAddr, State) ->
    State#state{current_packet_source = RemoteAddr, current_packet_via = undefined}.

%% Server-side anti-amplification accounting/gating (RFC 9000 §8.1).
%% A blocked server arms no probe, so a receive that lifts the block has
%% to plan one: it sends nothing in flight, and nothing else would.
amp_account_recv(
    Size, #state{cfg = #conn_cfg{role = server}, hs = #hs{address_validated = false}} = State
) ->
    amp_add_received(Size, State);
amp_account_recv(_Size, State) ->
    State.

%% The limit is on what an address sent (RFC 9000 Section 8), so a datagram
%% from another one counts only once the client is followed there
%% (follow_handshake_peer/4).
amp_account_from(RemoteAddr, Size, #state{remote_addr = RemoteAddr} = State) ->
    amp_account_recv(Size, from_source(RemoteAddr, State));
amp_account_from(RemoteAddr, _Size, State) ->
    from_source(RemoteAddr, State).

amp_add_received(Size, #state{hs = HS} = State0) ->
    State = State0#state{hs = HS#hs{amp_rx = HS#hs.amp_rx + Size, amp_probe_blocked = false}},
    Lifted = amplification_blocked(State0) andalso not amplification_blocked(State),
    State#state{pto_dirty = State#state.pto_dirty orelse Lifted}.

%% Both gates a pre-handshake packet has to clear, in the only order
%% that lets a refusal cost nothing.
%%
%% Amplification first and congestion second, because only the second
%% has state to spend: a packet refused here has not taken a packet
%% number, has not been counted as sent and has not drawn on the pacer,
%% so its later attempt is a first attempt rather than a retry. Both
%% refusals put the frames in the same per-space queue, which is what
%% keeps a flight in order across the two.
%%
-spec gate(
    quic_loss:space(), boolean(), non_neg_integer(), iodata(), iodata(), [term()], #state{}
) ->
    {ok, #state{}} | {deferred, #state{}}.
%%
%% A refused probe that replays sent data is not queued: what it carries
%% is still outstanding, so the next probe carries it again, and a queued
%% copy per expiry is what filled the queue. One taken from the queue goes
%% back there (send_pending_hs_probe/2).
gate(Space, InFlight, Size, Datagram, Payload, Frames, State) ->
    case amp_allows(Datagram, State) of
        false when (State#state.hs)#hs.hs_probe ->
            {deferred, State#state{hs = (State#state.hs)#hs{amp_probe_blocked = true}}};
        false ->
            {deferred, enqueue_hs(Space, Payload, Frames, State)};
        true ->
            admit(Space, InFlight, Size, Payload, Frames, State)
    end.

%% RFC 9000 Section 8.1: until it has validated the peer address a
%% server may send at most three times what it has received. The limit
%% is absolute, so unlike the congestion window it has no probe
%% exemption. An address the client moved to during the handshake has
%% its own limit until its path is validated (Section 9.3.1).
amp_allows(Datagram, #state{cfg = #conn_cfg{role = server}} = State) ->
    datagram_cost(Datagram, State) =< amp_room(State);
amp_allows(_Datagram, _State) ->
    true.

%% What the limit leaves before the client's address is validated.
hs_room(#state{
    cfg = #conn_cfg{role = server}, hs = #hs{address_validated = false, amp_tx = Tx, amp_rx = Rx}
}) ->
    max(0, 3 * Rx - Tx);
hs_room(_State) ->
    infinity.

datagram_cost({long, _Level, Packet, Pad}, #state{hs = #hs{dgram = Open}}) ->
    {_, Cost} = long_cost(Packet, Pad, Open),
    Cost;
datagram_cost(Datagram, _State) ->
    erlang:iolist_size(Datagram).

amp_charge(
    Size, #state{cfg = #conn_cfg{role = server}, hs = #hs{address_validated = false} = HS} = State
) ->
    State#state{hs = HS#hs{amp_tx = HS#hs.amp_tx + Size}};
amp_charge(_Size, State) ->
    State.

%% Put the datagram on the wire and charge it, in that order: nothing is
%% spent until both gates have passed. A packet for the open datagram is
%% charged now and goes out with it.
emit({long, Level, Packet, Pad}, Meta, #state{hs = #hs{dgram = Open}} = State0) ->
    State =
        case long_cost(Packet, Pad, Open) of
            {open, _} -> flush_long_datagram(State0);
            {append, _} -> State0
        end,
    #hs{dgram = Open1} = HS = State#state.hs,
    {_, Cost} = long_cost(Packet, Pad, Open1),
    {Initials, Handshakes, Size, Pad0} = Open1,
    Dgram =
        case Level of
            initial ->
                {[Packet | Initials], Handshakes, Size + byte_size(Packet), Pad0 orelse Pad};
            handshake ->
                {Initials, [Packet | Handshakes], Size + byte_size(Packet), Pad0 orelse Pad}
        end,
    State1 = State#state{hs = HS#hs{dgram = Dgram, amp_tx = HS#hs.amp_tx + Cost}},
    register_now(Meta, erlang:monotonic_time(millisecond), charge_remote(Cost, State1));
emit(
    Datagram,
    Meta,
    #state{cfg = #conn_cfg{role = server}, hs = #hs{address_validated = false}} = State
) ->
    Size = erlang:iolist_size(Datagram),
    State1 = State#state{
        socket_state = send_and_take_socket_state(Datagram, State),
        hs = (State#state.hs)#hs{amp_tx = (State#state.hs)#hs.amp_tx + Size}
    },
    register_now(Meta, erlang:monotonic_time(millisecond), charge_remote(Size, State1));
emit(Datagram, Meta, State) ->
    State1 = State#state{socket_state = send_and_take_socket_state(Datagram, State)},
    State2 = charge_remote(erlang:iolist_size(Datagram), State1),
    register_now(Meta, erlang:monotonic_time(millisecond), State2).

charge_remote(Size, #state{remote_addr = Addr} = State) ->
    charge_pending_path(Addr, current_via(State), Size, State).

%% Only a packet in flight is tracked or charged (RFC 9002 Section 2).
register_now({_Space, _PN, _Size, _Frames, _AckEliciting, false}, _Now, State) ->
    State;
register_now({Space, PN, Size, Frames, AckEliciting, true}, Now, State) ->
    LossState = quic_loss:on_packet_sent(
        Space, State#state.loss_state, PN, Size, AckEliciting, true, Frames, Now
    ),
    State#state{
        loss_state = LossState,
        cc_state = quic_cc:on_packet_sent(State#state.cc_state, Size),
        pto_dirty = true
    }.

%% Mark the peer address validated once a server decrypts a Handshake
%% packet from it (RFC 9000 §8.1) — lifts the amplification limit.
amp_mark_validated(
    handshake,
    #state{
        cfg = #conn_cfg{role = server, listener = Listener}, hs = #hs{address_validated = false}
    } = State
) ->
    case is_pid(Listener) of
        true -> quic_listener:address_validated(Listener, self());
        false -> ok
    end,
    State#state{hs = (State#state.hs)#hs{address_validated = true}};
amp_mark_validated(_Type, State) ->
    State.

%% RFC 9001 Section 4.9.1: a server discards its Initial keys once it
%% first successfully processes a Handshake packet. The trigger is
%% receiving one, not lifting the amplification limit, which may already
%% have been lifted by a validated token.
server_discard_initial(handshake, #state{cfg = #conn_cfg{role = server}} = State) ->
    discard_initial(State);
server_discard_initial(_Type, State) ->
    State.

%% RFC 9001 Section 4.9.3: after receiving a 1-RTT packet a server MUST
%% discard its 0-RTT keys within a short time, three PTOs recommended.
%% Packet reordering can deliver a 0-RTT packet after a 1-RTT one, so
%% the keys are retained for the window and dropped when it closes.
%% Runs after the packet decrypted and its frames processed, which is
%% the receive event the section names. Arms once; the deadline never
%% moves, and the timer is re-armed for the remainder when its message
%% arrives early.
server_schedule_0rtt_discard(
    app,
    #state{
        cfg = #conn_cfg{role = server},
        early_keys_discard_timer = undefined,
        early_keys_discard_deadline = undefined,
        hs = #hs{early_keys = {_, _}},
        loss_state = LossState
    } = State
) ->
    Now = erlang:monotonic_time(millisecond),
    Delay = early_keys_discard_delay(LossState),
    State#state{
        early_keys_discard_deadline = Now + Delay,
        early_keys_discard_timer = start_timer(Delay, early_keys_discard_timeout)
    };
server_schedule_0rtt_discard(_Type, State) ->
    State.

%% Three times the application-space PTO without backoff (RFC 9001
%% Section 4.9.3), the same measure the drain timer uses (RFC 9000
%% Section 10.2).
early_keys_discard_delay(undefined) -> 3000;
early_keys_discard_delay(LossState) -> 3 * quic_loss:base_pto(LossState).

%% Batched variant of handle_packet/2: same anti-amplification
%% accounting per datagram, one drain per batch. The batched delivery
%% path previously skipped accounting entirely, so a server's amp budget
%% froze at the first datagram under load and held flights never went
%% out.
handle_packets_batch(Packets, State) ->
    State1 = amp_account_recv(lists:sum([byte_size(P) || P <- Packets]), State),
    coalescing_pass(
        fun(S0) ->
            S1 = do_handle_packets_batch(Packets, S0),
            send_blocked(S1)
        end,
        State1
    ).

handle_packets_batch(RemoteAddr, Packets, State) ->
    lists:foldl(
        fun(Run, S) -> handle_packets_run(RemoteAddr, Run, S) end, State, by_dcid(Packets, State)
    ).

handle_packets_run(RemoteAddr, Packets, State0) ->
    Size = lists:sum([byte_size(P) || P <- Packets]),
    State1 = account_path_recv(
        RemoteAddr, undefined, Size, amp_account_from(RemoteAddr, Size, State0)
    ),
    State2 = coalescing_pass(
        fun(S) ->
            S0 = with_pass_dcid(hd(Packets), S),
            S1 = do_handle_packets_batch(Packets, S0),
            S2 = peer_decided(
                note_hs_dcid(RemoteAddr, S0, follow_handshake_peer(RemoteAddr, Size, S0, S1))
            ),
            send_blocked(challenge_completed(S0, S2))
        end,
        hold_owner_events(RemoteAddr, State1)
    ),
    release_owner_events(tell_peer_address(State0#state.remote_addr, State2)).

%% Handle batch of packets from GRO - process all without re-entering gen_statem
%% This is more efficient than receiving multiple messages
do_handle_packets_batch([], State) ->
    State;
do_handle_packets_batch([<<0:1, 1:1, _:6, _/binary>> | _] = Packets, State) ->
    %% Leading run of short-header (1-RTT) datagrams: open the whole
    %% run in one NIF call when the fused fast path applies.
    case fused_run_keys(State) of
        {ok, Keys} ->
            handle_short_run(Packets, Keys, State);
        no ->
            [Packet | Rest] = Packets,
            do_handle_packets_batch(Rest, handle_packet_loop(Packet, State))
    end;
do_handle_packets_batch([Packet | Rest], State) ->
    NewState = handle_packet_loop(Packet, State),
    do_handle_packets_batch(Rest, NewState).

%% Peer-direction keys for the batched fused open, under the same
%% no-key-update-in-flight condition as fused_decrypt_keys/2.
fused_run_keys(#state{app_keys = undefined}) ->
    no;
fused_run_keys(#state{cfg = #conn_cfg{role = server}, hs = #hs{tls_state = TlsState}}) when
    TlsState =/= ?TLS_HANDSHAKE_COMPLETE
->
    no;
fused_run_keys(#state{app_keys = {ClientKeys, ServerKeys}, cfg = #conn_cfg{role = Role}} = State) ->
    Current =
        case Role of
            client -> ServerKeys;
            server -> ClientKeys
        end,
    fused_decrypt_keys(Current, State).

handle_short_run(Packets, Keys, State) ->
    {Run, Tail} = take_short_run(Packets, []),
    #crypto_keys{iv = IV, cipher = Cipher} = Keys,
    Key = quic_aead_ctx:aead_key(Keys),
    HP = quic_aead_ctx:hp_key(Keys),
    case
        quic_aead_ctx:open_run(
            Cipher,
            Key,
            IV,
            HP,
            get_largest_recv(app, State),
            get_current_key_phase(State),
            byte_size((State#state.cfg)#conn_cfg.scid),
            Run
        )
    of
        {ok, Results} ->
            State1 = opened_run(Results, State),
            case lists:nthtail(length(Results), Run) of
                [] ->
                    do_handle_packets_batch(Tail, State1);
                [Unopened | RunRest] ->
                    %% First datagram the NIF could not open takes the
                    %% generic path (slow decrypt, key-phase transition,
                    %% stateless-reset check), then keep batching.
                    State2 = handle_packet_loop(Unopened, State1),
                    do_handle_packets_batch(RunRest ++ Tail, State2)
            end;
        fallback ->
            [Packet | Rest] = Packets,
            do_handle_packets_batch(Rest, handle_packet_loop(Packet, State))
    end.

opened_run(Results, State) ->
    case not_newer_at_left_address(Results, State) of
        [] -> State;
        Kept -> server_schedule_0rtt_discard(app, fold_opened(Kept, State))
    end.

not_newer_at_left_address(Results, State) ->
    case at_left_address(State) of
        true -> [R || {PN, _, _} = R <- Results, PN =< get_largest_recv(app, State)];
        false -> Results
    end.

take_short_run([<<0:1, 1:1, _:6, _/binary>> = P | Rest], Acc) ->
    take_short_run(Rest, [P | Acc]);
take_short_run(Rest, Acc) ->
    {lists:reverse(Acc), Rest}.

%% Post-decrypt processing for a batch-opened run: the same per-packet
%% effects as the fused branch of decrypt_app_packet/4 followed by the
%% `processed' branch of handle_packet_loop/2, with the per-packet
%% bookkeeping collapsed where the run's shape allows it.
%%
%% One monotonic_time sample serves the whole run (runs are opened
%% well under a millisecond, and nothing reads the counter mid-fold).
fold_opened(Results, State) ->
    Now = erlang:monotonic_time(millisecond),
    %% Contiguous-run fast path: when the whole opened run continues the
    %% receive sequence exactly (PNs consecutive from largest_recv + 1,
    %% which also means the head ACK range extends in place), the
    %% per-packet receive bookkeeping collapses into one state update:
    %% largest/ranges/spin from the last packet, every packet classified
    %% sequential. Any other shape takes the per-packet path unchanged.
    case State#state.pn_app of
        #pn_space{largest_recv = L, ack_ranges = [{RangeStart, L} | RestRanges]} = PNSpace when
            is_integer(L)
        ->
            case seq_run_last(Results, L + 1) of
                {LastPN, LastFB} ->
                    SpinRecv = (LastFB bsr 5) band 1,
                    SpinOut =
                        case (State#state.cfg)#conn_cfg.spin_bit_enabled of
                            false -> State#state.spin_outgoing;
                            true when (State#state.cfg)#conn_cfg.role =:= client -> 1 - SpinRecv;
                            true -> SpinRecv
                        end,
                    NewPNSpace = PNSpace#pn_space{
                        largest_recv = LastPN,
                        recv_time = Now,
                        ack_ranges = [{RangeStart, LastPN} | RestRanges]
                    },
                    Recv = {NewPNSpace, SpinRecv, LastPN, SpinOut, Now},
                    case stream_train(Results, State) of
                        {ok, StreamId, FirstOff, RevChunks, Total, N} ->
                            apply_stream_train(
                                StreamId, FirstOff, RevChunks, Total, N, Recv, State
                            );
                        no ->
                            fold_opened_seq(Results, with_recv(Recv, State), 0, 0)
                    end;
                no ->
                    fold_opened(new_packets(Results, PNSpace), State, Now, 0, 0)
            end;
        PNSpace ->
            fold_opened(new_packets(Results, PNSpace), State, Now, 0, 0)
    end.

%% The run without packets already received, before it or within it.
new_packets(Results, PNSpace) ->
    new_packets(Results, PNSpace, []).

new_packets([], _PNSpace, Acc) ->
    lists:reverse(Acc);
new_packets([{PN, _, _} = Result | Rest], PNSpace, Acc) ->
    case received_before(PN, PNSpace) orelse lists:keymember(PN, 1, Acc) of
        true -> new_packets(Rest, PNSpace, Acc);
        false -> new_packets(Rest, PNSpace, [Result | Acc])
    end.

%% Receive bookkeeping of a contiguous run, every packet sequential.
with_recv({PNSpace, SpinRecv, LastPN, SpinOut, Now}, State) ->
    State#state{
        pn_app = PNSpace,
        last_recv_trigger = sequential,
        spin_recv = SpinRecv,
        spin_recv_largest_pn = LastPN,
        spin_outgoing = SpinOut,
        last_activity = Now,
        ack_eliciting_since_recv = false
    }.

%% Last {PN, FirstByte} of a run iff PNs are consecutive from Expected.
seq_run_last([{PN, FB, _}], PN) when not ?SHORT_RESERVED_BITS(FB) ->
    {PN, FB};
seq_run_last([{PN, FB, _} | [{PN2, _, _} | _] = Rest], PN) when
    PN2 =:= PN + 1, not ?SHORT_RESERVED_BITS(FB)
->
    seq_run_last(Rest, PN2);
seq_run_last(_, _) ->
    no.

%% Per-packet loop for a contiguous run: receive bookkeeping already
%% applied for the whole train, every packet known sequential.
fold_opened_seq([], State, N, Elicited) ->
    fold_opened_finish(State, N, Elicited);
fold_opened_seq([{_PN, _FB, Opened} | Rest], State, N, Elicited) ->
    {ok, NewState, Frames} = opened_frames(Opened, State),
    ?QLOG_EMIT_PACKET_RECEIVED((NewState#state.cfg)#conn_cfg.qlog_ctx, #{
        packet_type => app,
        frames => Frames
    }),
    ?QLOG_EMIT_FRAMES_PROCESSED((NewState#state.cfg)#conn_cfg.qlog_ctx, Frames),
    {State2, Elicited2} =
        case quic_ack:contains_ack_eliciting_frames(Frames) of
            false ->
                {NewState, Elicited};
            true ->
                case should_delay_ack(Frames) of
                    true ->
                        {schedule_delayed_ack(app, NewState), Elicited};
                    false ->
                        case NewState#state.last_recv_trigger of
                            %% An IMMEDIATE_ACK in the run
                            reordered ->
                                {(send_app_ack(NewState))#state{last_recv_trigger = sequential}, 0};
                            sequential ->
                                {NewState, Elicited + 1}
                        end
                end
        end,
    fold_opened_seq(Rest, State2, N + 1, Elicited2).

%% Per-packet loop for a run that is not one contiguous sequence.
fold_opened([], State, _Now, N, Elicited) ->
    fold_opened_finish(State, N, Elicited);
fold_opened([{_PN, FirstByte, _Opened} | _], State, _Now, N, Elicited) when
    ?SHORT_RESERVED_BITS(FirstByte)
->
    fold_opened_finish(reserved_bits_close(app, State), N, Elicited);
fold_opened([{PN, FirstByte, Opened} | Rest], State, Now, N, Elicited) ->
    StateF = record_app_recv(FirstByte, PN, State, Now),
    {ok, NewState, Frames} = opened_frames(Opened, StateF),
    ?QLOG_EMIT_PACKET_RECEIVED((NewState#state.cfg)#conn_cfg.qlog_ctx, #{
        packet_type => app,
        frames => Frames
    }),
    ?QLOG_EMIT_FRAMES_PROCESSED((NewState#state.cfg)#conn_cfg.qlog_ctx, Frames),
    %% Per-packet ACK policy identical to maybe_send_ack(app, ...),
    %% except the count-based decimation increment is accumulated
    %% across the run and applied once at the end.
    {State2, Elicited2} =
        case quic_ack:contains_ack_eliciting_frames(Frames) of
            false ->
                {NewState, Elicited};
            true ->
                case should_delay_ack(Frames) of
                    true ->
                        {schedule_delayed_ack(app, NewState), Elicited};
                    false ->
                        case NewState#state.last_recv_trigger of
                            reordered ->
                                %% send_app_ack acks everything seen so
                                %% far and clears the count, so pending
                                %% increments are dropped with it.
                                {send_app_ack(NewState), 0};
                            sequential ->
                                {NewState, Elicited + 1}
                        end
                end
        end,
    fold_opened(Rest, State2, Now, N + 1, Elicited2).

%% Apply the run's packet count and its accumulated ack-eliciting
%% count. Inside a receive pass decimation only counts (the pass end
%% flushes), so one increment and one arm_ack_timer serve the run;
%% outside a pass each increment gets the threshold check it would
%% have had per packet.
fold_opened_finish(State1, N, Elicited) ->
    bump(?C_PACKETS_RECEIVED, N, State1),
    case {Elicited, State1#state.recv_pass} of
        {0, _} ->
            State1;
        {_, true} ->
            State1#state{ack_elicited_count = State1#state.ack_elicited_count + Elicited};
        {_, false} ->
            lists:foldl(
                fun(_, S) -> maybe_decimate_app_ack(S) end, State1, lists:seq(1, Elicited)
            )
    end.

%% Consume an open_run result: the NIF returns either a pre-parsed
%% frame list (term-identical to quic_frame:decode/1 output) or
%% {raw, Plain} for packets with frame types outside the fast path,
%% which keep the generic decoder and its error semantics. Parsed
%% frames go through the same per-frame processing as the decoder
%% loop.
opened_frames({raw, Plain}, State) ->
    decode_and_process_streaming(app, Plain, State);
opened_frames(Frames, State) when is_list(Frames) ->
    NewState = lists:foldl(
        fun(F, S) -> process_frame_track_probing(app, F, S) end, State, Frames
    ),
    {ok, packet_done(NewState), Frames}.

%% Textbook bulk train: every packet in the run carries exactly one
%% stream frame, all for the same stream, offsets contiguous, no FIN,
%% and qlog is off (its per-packet events would be skipped). Returns
%% the chunks in reverse order.
stream_train(Results, State) ->
    case ?QLOG_ENABLED((State#state.cfg)#conn_cfg.qlog_ctx) of
        true -> no;
        false -> allowed_train(stream_train(Results, undefined, undefined, [], 0, 0), State)
    end.

%% A train the peer may not send goes the per-packet way, which closes.
allowed_train({ok, Sid, _, _, _, _} = Train, State) ->
    case sending_side_violation(Sid, State) of
        none -> Train;
        _ -> no
    end;
allowed_train(no, _State) ->
    no.

stream_train([], Sid, _NextOff, RevChunks, Total, N) when Sid =/= undefined ->
    {Off, _} = lists:last(RevChunks),
    {ok, Sid, Off, RevChunks, Total, N};
stream_train(
    [{_PN, _FB, [{stream, Sid, Off, Data, false}]} | Rest], undefined, undefined, [], 0, 0
) ->
    stream_train(Rest, Sid, Off + byte_size(Data), [{Off, Data}], byte_size(Data), 1);
stream_train(
    [{_PN, _FB, [{stream, Sid, Off, Data, false}]} | Rest], Sid, Off, RevChunks, Total, N
) ->
    stream_train(
        Rest,
        Sid,
        Off + byte_size(Data),
        [{Off, Data} | RevChunks],
        Total + byte_size(Data),
        N + 1
    );
stream_train(_, _, _, _, _, _) ->
    no.

%% One bookkeeping pass for a whole contiguous stream train: the same
%% conditions as the lean clause of do_process_stream_data_buffered/5,
%% checked once with the train's totals; any deviation replays the
%% train through the per-packet path.
%% Inside a receive pass the run's bookkeeping (Recv), the stream update
%% and fold_opened_finish/3 are written in one record update.
apply_stream_train(StreamId, FirstOff, RevChunks, Total, N, Recv, State) ->
    case State#state.streams of
        #{
            StreamId := #stream_state{
                recv_offset = FirstOff,
                recv_max_data = RecvMaxData,
                final_size = undefined,
                recv_reset_at = undefined,
                recv_buffer = RB
            } = Stream
        } ->
            EndOffset = FirstOff + Total,
            NewDataReceived = State#state.data_received + Total,
            HalfWindow = (State#state.cfg)#conn_cfg.fc_max_receive_window div 2,
            case
                Total > 0 andalso
                    gb_trees:is_empty(RB) andalso
                    RecvMaxData - EndOffset >= HalfWindow andalso
                    State#state.max_data_local - NewDataReceived >= HalfWindow andalso
                    State#state.recv_buffer_bytes + Total =< ?MAX_RECV_BUFFER_BYTES
            of
                true ->
                    PendDeliver = deliver_stream_train(StreamId, RevChunks, State),
                    Streams = maps:put(
                        StreamId,
                        Stream#stream_state{recv_offset = EndOffset},
                        State#state.streams
                    ),
                    case State#state.recv_pass of
                        true ->
                            bump(?C_PACKETS_RECEIVED, N, State),
                            {PNSpace, SpinRecv, LastPN, SpinOut, Now} = Recv,
                            State#state{
                                pn_app = PNSpace,
                                last_recv_trigger = sequential,
                                spin_recv = SpinRecv,
                                spin_recv_largest_pn = LastPN,
                                spin_outgoing = SpinOut,
                                last_activity = Now,
                                ack_eliciting_since_recv = false,
                                streams = Streams,
                                data_received = NewDataReceived,
                                pend_deliver = PendDeliver,
                                has_non_probing_frame = true,
                                ack_elicited_count = State#state.ack_elicited_count + N
                            };
                        false ->
                            State1 = with_recv(Recv, State),
                            fold_opened_finish(
                                State1#state{
                                    streams = Streams,
                                    data_received = NewDataReceived,
                                    pend_deliver = PendDeliver,
                                    has_non_probing_frame = true
                                },
                                N,
                                N
                            )
                    end;
                false ->
                    stream_train_fallback(StreamId, RevChunks, with_recv(Recv, State))
            end;
        _ ->
            stream_train_fallback(StreamId, RevChunks, with_recv(Recv, State))
    end.

%% Deviating train: replay it through the ordinary per-packet path.
stream_train_fallback(StreamId, RevChunks, State) ->
    {StateN, N} = lists:foldr(
        fun({Off, Data}, {Acc, Cnt}) ->
            {process_stream_data(StreamId, Off, Data, false, Acc), Cnt + 1}
        end,
        {State, 0},
        RevChunks
    ),
    fold_opened_finish(StateN#state{has_non_probing_frame = true}, N, N).

%% Deliver a whole train with the delivery contract of
%% deliver_stream_data/4: merged into the pending run under coalescing
%% (the chunks are adjacent and in order by construction), one message
%% per chunk in stream order otherwise. Returns the new pend_deliver.
deliver_stream_train(StreamId, RevChunks, #state{pend_deliver = {held, Events}}) ->
    {held, [{stream_data, StreamId, Data, false} || {_Off, Data} <- RevChunks] ++ Events};
deliver_stream_train(
    StreamId,
    RevChunks,
    #state{recv_pass = true, cfg = #conn_cfg{delivery_coalescing = true}} = State
) ->
    RevData = [Data || {_Off, Data} <- RevChunks],
    case State#state.pend_deliver of
        {StreamId, Acc, F} ->
            {StreamId, RevData ++ Acc, F};
        none ->
            {StreamId, RevData, false};
        {OtherId, Acc, F} ->
            State#state.owner ! {quic, self(), {stream_data, OtherId, run_binary(Acc), F}},
            {StreamId, RevData, false}
    end;
deliver_stream_train(StreamId, RevChunks, State) ->
    Owner = State#state.owner,
    lists:foreach(
        fun({_Off, Data}) -> Owner ! {quic, self(), {stream_data, StreamId, Data, false}} end,
        lists:reverse(RevChunks)
    ),
    State#state.pend_deliver.

%% One server receive pass: process the packets of a listener message
%% (source tracking, frame classification, RFC 9000 §9.1 migration
%% check) without the per-message flushes - the caller flushes once
%% per drain. Opens the receive pass when it is the first message.
server_recv_pass(Packets, RemoteAddr, Via, #state{remote_addr = Before} = State0) ->
    %% A notice that waited for the owner goes ahead of what comes next.
    State = tell_peer_address(Before, State0),
    Decided = lists:foldl(
        fun
            (Run, #state{close_reason = undefined} = S) ->
                do_server_recv_pass(Run, RemoteAddr, Via, S);
            (_Run, S) ->
                S
        end,
        hold_owner_events(RemoteAddr, State),
        by_dcid(Packets, State)
    ),
    release_owner_events(tell_peer_address(Before, Decided)).

do_server_recv_pass([First | _] = Packets, RemoteAddr, Via, #state{mig = Mig0} = State) ->
    PassDCID = datagram_dcid(First, State),
    Elsewhere = {RemoteAddr, Via} =/= {State#state.remote_addr, current_via(State)},
    State1 = State#state{
        %% Read by a probe that is answered before the pass is decided.
        mig =
            case Elsewhere of
                true -> Mig0#mig{pass_dcid = PassDCID};
                false -> Mig0
            end,
        current_packet_source = RemoteAddr,
        current_packet_via = Via,
        has_non_probing_frame = false,
        recv_pass = true,
        hold_pass_frames = Elsewhere
    },
    TotalSize = lists:sum([byte_size(P) || P <- Packets]),
    NewState = handle_packets_batch(Packets, account_path_recv(RemoteAddr, Via, TotalSize, State1)),
    %% RFC 9000 Section 9.3: only the highest-numbered non-probing packet
    %% moves the peer's address, so a pass that raised nothing is a late one.
    Newest = pass_largest(NewState) =/= pass_largest(State),
    Decided =
        case NewState#state.has_non_probing_frame andalso Newest of
            true ->
                Mig = NewState#state.mig,
                SamePath =
                    RemoteAddr =:= NewState#state.remote_addr andalso
                        Via =:= current_via(NewState),
                case Mig of
                    #mig{
                        peer_dcid = PassDCID, pass_dcid = undefined, alt_paths = [], homes = Homes
                    } when
                        SamePath andalso PassDCID =/= undefined andalso
                            (map_size(Homes) =:= 0 orelse map_get(PassDCID, Homes) =:= {Via, 0})
                    ->
                        %% Nothing moved: the address-change check and the
                        %% two updates around it would write back what is
                        %% already there.
                        NewState;
                    _ ->
                        decide_path(First, RemoteAddr, Via, SamePath, TotalSize, NewState)
                end;
            false ->
                NewState#state{mig = (NewState#state.mig)#mig{pass_dcid = undefined}}
        end,
    send_pass_frames(Decided).

%% What the newest packet says of where the peer is, unless it was sent to
%% another address of ours than the one it came to.
decide_path(First, RemoteAddr, Via, SamePath, TotalSize, State0) ->
    DCID = datagram_dcid(First, State0),
    #state{mig = Mig} = State = seen_at(Via, DCID, 1, State0),
    case belongs_elsewhere(DCID, Via, State) of
        true ->
            State#state{mig = Mig#mig{pass_dcid = undefined}};
        false ->
            Changed = maybe_handle_address_change(
                {path, Via, RemoteAddr}, TotalSize, State#state{mig = Mig#mig{pass_dcid = DCID}}
            ),
            Noted = note_peer_dcid(RemoteAddr, Via, told_dcid(First, State), Changed),
            case SamePath of
                true -> forget_failed_paths(Noted);
                false -> Noted
            end
    end.

%% A client validates the preferred address before it moves there (RFC 9000
%% Section 9.6.2), so the server has seen it probe, unless the probe was copied
%% to another address and came there first.
probed_at(undefined, _State) ->
    true;
probed_at(
    Via,
    #state{mig = #mig{pending_peer_validation = Pending, alt_paths = Paths, homes = Homes}} = State
) ->
    Via =:= current_via(State) orelse
        lists:any(fun(P) -> P =/= undefined andalso P#path_state.via =:= Via end, [Pending | Paths]) orelse
        lists:any(fun({Home, _}) -> Home =:= Via end, maps:values(Homes)).

%% A client sends to another CID of ours at each address of ours (RFC 9000
%% Section 9.5). So a packet can have been sent to another one than it came to,
%% and been copied there by someone else. The home of a CID is the address it is
%% seen at first. That can be a copy's, so it moves when ?HOME_MOVES_AFTER newest
%% packets in a row come to another: nobody can take a client away for longer
%% than they copy its packets.
belongs_elsewhere(DCID, Via, State) ->
    case home_of(DCID, State) of
        {Home, _} -> Home =/= Via;
        none -> false
    end.

%% The CID of the handshake belongs to the address the client connected to.
home_of(DCID, #state{cfg = #conn_cfg{scid = DCID}}) ->
    {undefined, fixed};
home_of(DCID, #state{mig = #mig{homes = Homes, peer_dcid = Used}} = State) ->
    case Homes of
        #{DCID := Home} -> Home;
        _ when DCID =:= Used -> {current_via(State), 0};
        _ -> none
    end.

%% A packet to DCID came to Via. Count is 0 for a probe, which says nothing of
%% where the client is.
seen_at(_Via, undefined, _Count, State) ->
    State;
seen_at(Via, DCID, Count, State) ->
    case home_of(DCID, State) of
        {_, fixed} ->
            State;
        {Via, 0} ->
            State;
        {_, probe} when Count =:= 0 ->
            %% One of the two can be a copy, and the later one tells better.
            set_home(DCID, {Via, probe}, State);
        none when Count =:= 0 ->
            set_home(DCID, {Via, probe}, State);
        {Via, _} ->
            set_home(DCID, {Via, 0}, State);
        {Home, probe} ->
            set_home(DCID, {Home, Count}, State);
        none ->
            case probed_at(Via, State) of
                true -> set_home(DCID, {Via, 0}, State);
                false -> set_home(DCID, {current_via(State), Count}, State)
            end;
        {_, N} when N + Count >= ?HOME_MOVES_AFTER ->
            set_home(DCID, {Via, 0}, State);
        {_, _} when Count =:= 0 ->
            State;
        {Home, N} ->
            set_home(DCID, {Home, N + Count}, State)
    end.

%% Those of CIDs the client has retired go when there are many.
set_home(DCID, Home, #state{cid_pool_state = Pool, mig = #mig{homes = Homes} = Mig} = State) ->
    Kept =
        case map_size(Homes) < ?MAX_HOMES of
            true -> Homes;
            false -> maps:with([E#cid_entry.cid || E <- quic_cid:local_entries(Pool)], Homes)
        end,
    State#state{mig = Mig#mig{homes = Kept#{DCID => Home}}}.

%% The frames held while the pass decided where the peer is, sent to
%% wherever that is now; dropped when the pass closed the connection.
send_pass_frames(#state{hold_pass_frames = false, pass_frames = []} = State) ->
    State;
send_pass_frames(#state{close_reason = CR} = State) when CR =/= undefined ->
    State#state{hold_pass_frames = false, pass_frames = []};
send_pass_frames(#state{pass_frames = Held} = State) ->
    lists:foldl(
        fun send_frame/2,
        State#state{hold_pass_frames = false, pass_frames = []},
        lists:reverse(Held)
    ).

pass_largest(#state{hs = #hs{pn_initial = I, pn_handshake = H}, pn_app = A}) ->
    {space_largest(I), space_largest(H), space_largest(A)}.

space_largest(#pn_space{largest_recv = Largest}) -> Largest;
space_largest(_) -> undefined.

%% The datagrams of a pass in runs that were sent to one CID of ours each. Which
%% one the peer sends to tells a rebinding from a migration (RFC 9000 Section
%% 9.5), so each run is decided for itself, and one that does not authenticate
%% decides nothing.
by_dcid([], _State) ->
    [];
by_dcid([_] = Packets, _State) ->
    [Packets];
by_dcid([First | Rest] = Packets, State) ->
    DCID = datagram_dcid(First, State),
    case lists:splitwith(fun(P) -> datagram_dcid(P, State) =:= DCID end, Rest) of
        {_, []} -> [Packets];
        {Same, Others} -> [[First | Same] | by_dcid(Others, State)]
    end.

%% The CID of ours a datagram was sent to. The packets coalesced in it have the
%% same one (handle_coalesced/3).
datagram_dcid(<<1:1, _:7, _:32, Len, DCID:Len/binary, _/binary>>, _State) ->
    DCID;
datagram_dcid(<<0:1, Rest/bits>>, #state{cfg = #conn_cfg{scid = SCID}}) ->
    Len = byte_size(SCID),
    case Rest of
        <<_:7, DCID:Len/binary, _/binary>> -> DCID;
        _ -> undefined
    end;
datagram_dcid(_Datagram, _State) ->
    undefined.

%% A 0-RTT packet that comes late can be sent to the ID the client made up for
%% its first packets. It uses one of ours by now.
told_dcid(<<1:1, _/bits>> = Datagram, #state{cfg = #conn_cfg{scid = SCID}} = State) ->
    case datagram_dcid(Datagram, State) of
        SCID -> SCID;
        _ -> undefined
    end;
told_dcid(Datagram, State) ->
    datagram_dcid(Datagram, State).

%% The CID of ours the peer sends to, on the path in use and on one to another
%% of our sockets that is being validated.
note_peer_dcid(_Addr, _Via, undefined, #state{mig = Mig} = State) ->
    State#state{mig = Mig#mig{pass_dcid = undefined}};
note_peer_dcid(Addr, Via, DCID, #state{mig = Mig0} = State) ->
    Mig = Mig0#mig{pass_dcid = undefined},
    case {on_path(Addr, Via, State), Mig#mig.pending_peer_validation} of
        {true, _} ->
            State#state{mig = Mig#mig{peer_dcid = DCID}};
        {false, #path_state{remote_addr = Addr, via = Via} = Path} ->
            State#state{
                mig = Mig#mig{pending_peer_validation = Path#path_state{peer_dcid = DCID}}
            };
        {false, _} ->
            State#state{mig = Mig}
    end.

%% Drain datagram messages already queued in the mailbox into the
%% current receive pass, so ACK emission, socket-batch flushing and
%% timer resets amortize over the whole train instead of running per
%% datagram. Stops as soon as a close is initiated (the remaining
%% messages are handled as ordinary events by the next state) or the
%% cap is hit (bounds time away from the event loop).
drain_recv_msgs(#state{close_reason = CR} = State, _N) when CR =/= undefined ->
    State;
drain_recv_msgs(State, 0) ->
    State;
drain_recv_msgs(#state{socket = Socket, cfg = #conn_cfg{role = client}} = State, N) ->
    receive
        {Udp, Socket, IP, Port, _} when ?UNKNOWN_SERVER(Udp, IP, Port, State) ->
            drain_recv_msgs(State, N - 1);
        {udp, Socket, IP, Port, Data} ->
            %% Collect the rest of the queued same-source datagrams so a
            %% train is opened as one batch instead of per message.
            State1 = State#state{current_packet_source = {IP, Port}},
            {Datagrams, Left} = collect_client_udp(Socket, IP, Port, N - 1, [Data]),
            drain_recv_msgs(handle_packets_batch(Datagrams, State1), Left);
        {udp_batch, Socket, IP, Port, Packets} ->
            State1 = State#state{current_packet_source = {IP, Port}},
            drain_recv_msgs(handle_packets_batch(Packets, State1), N - 1)
    after 0 ->
        State
    end;
drain_recv_msgs(#state{cfg = #conn_cfg{role = server}} = State, N) ->
    receive
        {quic_packet, Data, RemoteAddr} ->
            drain_recv_msgs(server_recv_pass([Data], RemoteAddr, undefined, State), N - 1);
        {quic_packets, Packets, RemoteAddr} ->
            drain_recv_msgs(server_recv_pass(Packets, RemoteAddr, undefined, State), N - 1);
        {quic_packet, Data, RemoteAddr, Via} ->
            drain_recv_msgs(server_recv_pass([Data], RemoteAddr, Via, State), N - 1)
    after 0 ->
        State
    end.

collect_client_udp(_Socket, _IP, _Port, 0, Acc) ->
    {lists:reverse(Acc), 0};
collect_client_udp(Socket, IP, Port, N, Acc) ->
    %% Both message shapes in one receive: taking only the single-datagram
    %% shape would pull those past earlier queued trains and reorder
    %% the connection's view of the wire.
    receive
        {udp, Socket, IP, Port, Data} ->
            collect_client_udp(Socket, IP, Port, N - 1, [Data | Acc]);
        {udp_batch, Socket, IP, Port, Packets} ->
            collect_client_udp(Socket, IP, Port, N - 1, lists:reverse(Packets, Acc))
    after 0 ->
        {lists:reverse(Acc), N}
    end.

handle_packet_loop(<<>>, #state{cfg = #conn_cfg{role = client, active_n = N}} = State) ->
    %% No more data to process - re-enable socket for client connections
    %% Note: With {active, N}, calling setopts resets the counter, so this is optional
    %% but provides safety in case socket went passive during processing
    client_rearm_active(State, N),
    replay_early_packets(State);
handle_packet_loop(<<>>, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% No more data to process - server socket managed by listener
    replay_early_packets(State);
handle_packet_loop(Data, State) ->
    %% Header/frame parsing runs on attacker-controlled bytes before (and
    %% during) AEAD checks and can raise on truncated/oversized input
    %% (badmatch, varint throws). Convert any such crash into a dropped
    %% datagram so a malformed packet can never take down the connection.
    Decoded =
        try
            decode_and_decrypt_packet(Data, State)
        catch
            %% Catch every parser failure class (badmatch/badarg are
            %% `error', the varint truncation guard is `throw') so no
            %% datagram can crash the process. `exit' is deliberately not
            %% caught: it is how the handshake signals an intentional
            %% abort (e.g. a failed PSK binder), which must terminate the
            %% connection rather than be swallowed as a dropped datagram.
            ErrClass:ErrReason when ErrClass =:= error; ErrClass =:= throw ->
                {error, {malformed, ErrClass, ErrReason}}
        end,
    case Decoded of
        {ok, Type, Frames, RemainingData, NewState, processed} ->
            %% Frames already processed by streaming decode
            ?QLOG_EMIT_PACKET_RECEIVED((NewState#state.cfg)#conn_cfg.qlog_ctx, #{
                packet_type => Type,
                frames => Frames
            }),

            %% Increment packet counter for liveness detection
            bump(?C_PACKETS_RECEIVED, 1, NewState),

            ?QLOG_EMIT_FRAMES_PROCESSED((NewState#state.cfg)#conn_cfg.qlog_ctx, Frames),

            %% Send ACK if packet contained ack-eliciting frames
            State2 = server_schedule_0rtt_discard(
                Type,
                server_discard_initial(
                    Type, amp_mark_validated(Type, maybe_send_ack(Type, Frames, NewState))
                )
            ),
            %% Continue with remaining coalesced packets
            handle_coalesced(Data, RemainingData, State2);
        {ok, Type, Frames, RemainingData, NewState} ->
            %% Legacy path - frames need to be processed
            ?QLOG_EMIT_PACKET_RECEIVED((NewState#state.cfg)#conn_cfg.qlog_ctx, #{
                packet_type => Type,
                frames => Frames
            }),

            bump(?C_PACKETS_RECEIVED, 1, NewState),
            State1 = packet_done(process_frames_noreenbl(Type, Frames, NewState)),
            ?QLOG_EMIT_FRAMES_PROCESSED((State1#state.cfg)#conn_cfg.qlog_ctx, Frames),
            State2 = server_schedule_0rtt_discard(
                Type,
                server_discard_initial(
                    Type, amp_mark_validated(Type, maybe_send_ack(Type, Frames, State1))
                )
            ),
            handle_coalesced(Data, RemainingData, State2);
        {duplicate, RemainingData} ->
            handle_coalesced(Data, RemainingData, State);
        {error, stateless_reset} ->
            %% RFC 9000 Section 10.3: Stateless reset received
            %% Immediately close the connection
            maybe_reenable_socket(State),
            State#state{close_reason = stateless_reset};
        {error, {version_negotiation, _} = Reason} ->
            %% RFC 9000 Section 6.2: the server speaks no version we do.
            %% Nothing may be sent in response, so just abandon the attempt.
            maybe_reenable_socket(State),
            State#state{close_reason = Reason};
        {error, handshake_incomplete} ->
            %% A server holds 1-RTT packets until the handshake completes
            %% (RFC 9001 Section 5.7).
            keep_early_packet(handshake_incomplete, Data, State);
        {error, Reason} when
            Reason =:= padding_only;
            Reason =:= empty_packet;
            Reason =:= invalid_fixed_bit;
            Reason =:= cid_too_long;
            Reason =:= retry_scid_is_our_dcid
        ->
            %% Trailing padding, or a packet the spec says to drop.
            maybe_reenable_socket(State),
            replay_early_packets(State);
        {error, no_app_keys} ->
            %% Overtook the handshake that brings its keys; kept for when
            %% they arrive.
            maybe_reenable_socket(State),
            keep_early_packet(no_app_keys, Data, State);
        {error, no_handshake_keys} when State#state.app_keys =:= undefined ->
            %% Overtook the Initial that brings its keys. With no 1-RTT
            %% keys yet, the level cannot have been discarded.
            maybe_reenable_socket(State),
            keep_early_packet(no_handshake_keys, Data, State);
        {error, Reason} when
            Reason =:= no_initial_keys; Reason =:= no_handshake_keys; Reason =:= no_early_keys
        ->
            %% A packet for keys that are gone or never came, which RFC 9001
            %% Section 4.9 says to drop: a late Initial or Handshake packet,
            %% or a 0-RTT packet without 0-RTT keys. The packets coalesced
            %% after it are still read (RFC 9000 Section 12.2).
            handle_coalesced(Data, next_coalesced_packet(Data), State);
        {error, Reason} ->
            %% Log decryption failure for debugging. Include the packet
            %% source, our CID expectation and the datagram head/tail so
            %% a misrouted datagram, a foreign connection's packet or a
            %% stateless reset can be told apart from a key/nonce bug.
            ?LOG_DEBUG(
                #{
                    what => packet_decode_decrypt_failed,
                    role => (State#state.cfg)#conn_cfg.role,
                    reason => log_reason(Reason),
                    size => byte_size(Data),
                    source => State#state.current_packet_source,
                    scid => binhex((State#state.cfg)#conn_cfg.scid),
                    dcid => binhex(State#state.dcid),
                    peer_cids => [
                        {E#cid_entry.seq_num, binhex(E#cid_entry.cid)}
                     || E <- quic_cid:peer_entries(State#state.cid_pool_state)
                    ],
                    head => binhex(binary:part(Data, 0, min(16, byte_size(Data)))),
                    tail => binhex(
                        binary:part(
                            Data,
                            byte_size(Data) - min(16, byte_size(Data)),
                            min(16, byte_size(Data))
                        )
                    )
                },
                ?QUIC_LOG_META
            ),
            case count_auth_failure(Reason, State) of
                {limit_reached, State1} ->
                    maybe_reenable_socket(State1),
                    State1;
                {ok, State1} ->
                    handle_coalesced(Data, next_coalesced_packet(Data), State1)
            end
    end.

%% The rest of a datagram after its packet at the head of Data. RFC 9000 Section
%% 12.2: what was sent to another CID than the first packet is ignored.
handle_coalesced(_Data, <<>>, State) ->
    handle_packet_loop(<<>>, State);
handle_coalesced(Data, Rest, State) ->
    case datagram_dcid(Rest, State) =:= datagram_dcid(Data, State) of
        true -> handle_packet_loop(Rest, State);
        false -> handle_packet_loop(<<>>, State)
    end.

%% A parser exception's term can hold the rest of the datagram.
log_reason({malformed, Class, Error}) when is_atom(Error) ->
    {malformed, Class, Error};
log_reason({malformed, Class, Error}) when is_tuple(Error), is_atom(element(1, Error)) ->
    {malformed, Class, element(1, Error)};
log_reason({malformed, Class, _}) ->
    {malformed, Class, other};
log_reason(Reason) ->
    Reason.

%% RFC 9001 Section 6.6: past the AEAD's integrity limit the connection
%% closes with AEAD_LIMIT_REACHED and processes no more packets.
count_auth_failure(decryption_failed, #state{auth_failures = N} = State) ->
    State1 = State#state{auth_failures = N + 1},
    case N + 1 > integrity_limit(State) of
        true ->
            {limit_reached,
                close_with_error(
                    app, transport, ?QUIC_AEAD_LIMIT_REACHED, 0, <<"integrity limit">>, State1
                )};
        false ->
            {ok, State1}
    end;
count_auth_failure(_Reason, State) ->
    {ok, State}.

integrity_limit(#state{app_keys = {#crypto_keys{cipher = Cipher}, _}}) ->
    aead_integrity_limit(Cipher);
integrity_limit(#state{hs = #hs{handshake_keys = {#crypto_keys{cipher = Cipher}, _}}}) ->
    aead_integrity_limit(Cipher);
integrity_limit(#state{}) ->
    aead_integrity_limit(aes_128_gcm).

aead_integrity_limit(aes_128_gcm) -> 1 bsl 52;
aead_integrity_limit(aes_256_gcm) -> 1 bsl 52;
aead_integrity_limit(chacha20_poly1305) -> 1 bsl 36.

%% Least time the last probe before a disconnect gets to be acknowledged.
-define(DISCONNECT_GRACE_MS, 1000).

%% RFC 9001 Section 5.7: a few datagrams that arrive before their keys
%% may be kept. Beyond the cap they are dropped, as before.
-define(MAX_EARLY_PACKETS, 8).

keep_early_packet(Reason, Data, #state{hs = #hs{early_packets = Early} = HS} = State) when
    length(Early) < ?MAX_EARLY_PACKETS
->
    Level =
        case Reason of
            no_handshake_keys -> handshake;
            no_app_keys -> app;
            handshake_incomplete -> app
        end,
    Entry = {Level, Data, State#state.current_packet_source},
    State#state{hs = HS#hs{early_packets = Early ++ [Entry]}};
keep_early_packet(_Reason, _Data, State) ->
    State.

%% Feed back the kept datagrams whose keys are now installed, oldest
%% first, from the address each came from.
replay_early_packets(#state{hs = #hs{early_packets = []}} = State) ->
    State;
replay_early_packets(#state{hs = #hs{early_packets = Early} = HS} = State) ->
    case lists:partition(fun({Level, _, _}) -> has_keys_for(Level, State) end, Early) of
        {[], _} ->
            State;
        {Ready, Waiting} ->
            #state{current_packet_source = Source, mig = #mig{pass_rx = Size, pass_dcid = DCID}} =
                State,
            State1 = lists:foldl(
                fun({_, Data, From}, Acc) ->
                    handle_packet_loop(
                        Data, with_pass_dcid(Data, reading_from(From, byte_size(Data), Acc))
                    )
                end,
                State#state{hs = HS#hs{early_packets = Waiting}},
                Ready
            ),
            #state{mig = Mig} = State2 = reading_from(Source, Size, State1),
            State2#state{mig = Mig#mig{pass_dcid = DCID}}
    end.

%% What a kept packet probes is limited by its own size (RFC 9000 Section 8),
%% not by the datagram that brought the keys.
reading_from(Source, Size, #state{mig = Mig} = State) ->
    State#state{current_packet_source = Source, mig = Mig#mig{pass_rx = Size}}.

has_keys_for(handshake, #state{hs = #hs{handshake_keys = Keys}}) ->
    Keys =/= undefined;
has_keys_for(app, #state{cfg = #conn_cfg{role = server}, hs = #hs{tls_state = TlsState}}) when
    TlsState =/= ?TLS_HANDSHAKE_COMPLETE
->
    false;
has_keys_for(app, #state{app_keys = Keys}) ->
    Keys =/= undefined.

%% RFC 9000 Section 12.2: the packets coalesced after one that cannot be
%% processed must still be processed.
next_coalesced_packet(Data) ->
    try
        skip_long_header_packet(Data)
    catch
        error:_ -> <<>>;
        throw:_ -> <<>>
    end.

skip_long_header_packet(
    <<1:1, _:1, TypeBits:2, _:4, Version:32, DCIDLen, _:DCIDLen/binary, SCIDLen, _:SCIDLen/binary,
        Rest0/binary>>
) when Version =/= 0 ->
    skip_long_header_body(quic_packet:bits_to_type(TypeBits, Version), Rest0);
skip_long_header_packet(_) ->
    <<>>.

skip_long_header_body(retry, _) ->
    <<>>;
skip_long_header_body(initial, Rest0) ->
    {TokenLen, Rest1} = quic_varint:decode(Rest0),
    <<_:TokenLen/binary, Rest/binary>> = Rest1,
    skip_long_header_body(handshake, Rest);
skip_long_header_body(_, Rest) ->
    {Len, Packet} = quic_varint:decode(Rest),
    <<_:Len/binary, Next/binary>> = Packet,
    Next.

binhex(Bin) when is_binary(Bin) -> binary:encode_hex(Bin);
binhex(Other) -> Other.

%% Re-enable socket for receiving - only for client connections.
%% Server connections use listener's socket which is managed by the listener.
%% With {active, N}, this resets the counter (provides safety margin).
maybe_reenable_socket(#state{cfg = #conn_cfg{role = client, active_n = N}} = State) ->
    client_rearm_active(State, N);
maybe_reenable_socket(#state{cfg = #conn_cfg{role = server}}) ->
    ok.

%% Decode and decrypt a packet
decode_and_decrypt_packet(Data, State) ->
    %% Check header form (first bit) and fixed bit (second bit)
    %% RFC 9000 Section 17.2/17.3: Fixed bit MUST be 1
    case Data of
        <<>> ->
            %% Empty remaining data, nothing to decode
            {error, empty_packet};
        <<0:8, _/binary>> ->
            %% First byte is 0x00 - this is padding (all zeros)
            %% Skip padding by treating as end of coalesced packets
            {error, padding_only};
        <<1:1, 0:1, _:6, Version:32, _/binary>> when Version =/= 0 ->
            %% Long header with the fixed bit clear: not a QUIC packet
            %% (RFC 9000 Section 17.2)
            {error, long_header_fixed_bit};
        <<1:1, _:7, _/binary>> ->
            %% Long header (bit 7 = 1)
            decode_long_header_packet(Data, State);
        <<0:1, 1:1, _:6, _/binary>> ->
            %% Short header (bit 7 = 0, fixed bit 6 = 1) - valid
            decode_short_header_packet(Data, State);
        <<0:1, 0:1, _:6, _/binary>> ->
            %% Short header form but fixed bit = 0 - invalid, skip as padding
            ?LOG_DEBUG(
                #{
                    what => invalid_short_header_fixed_bit,
                    first_byte => binary:first(Data)
                },
                ?QUIC_LOG_META
            ),
            {error, invalid_fixed_bit};
        _ ->
            {error, invalid_packet}
    end.

%% Decode long header packet (Initial, Handshake, etc.)
decode_long_header_packet(Data, State) ->
    %% Parse unprotected header to get DCID length
    <<FirstByte, Version:32, DCIDLen, Rest/binary>> = Data,
    <<DCID:DCIDLen/binary, SCIDLen, Rest2/binary>> = Rest,
    <<SCID:SCIDLen/binary, Rest3/binary>> = Rest2,

    TypeBits = (FirstByte bsr 4) band 2#11,

    case Version of
        0 ->
            handle_version_negotiation(DCID, SCID, Rest3, State);
        _ when DCIDLen > 20; SCIDLen > 20 ->
            {error, cid_too_long};
        _ ->
            %% RFC 9368: a client that offered other acceptable versions
            %% adopts the one the server switched to.
            State1 = maybe_adopt_peer_version(Version, State),
            %% The type bits are version-specific (RFC 9369 §3.2)
            Type = quic_packet:bits_to_type(TypeBits, Version),
            case server_scid_changed(Type, SCID, State1) of
                true ->
                    {error, server_scid_changed};
                false ->
                    decode_long_header_type(
                        Type, Data, FirstByte, Version, DCID, SCID, Rest3, State1
                    )
            end
    end.

%% RFC 9000 Section 7.2: once a client has a valid Initial from the
%% server, it discards packets with another Source Connection ID.
server_scid_changed(retry, _SCID, _State) ->
    false;
server_scid_changed(_Type, SCID, #state{
    cfg = #conn_cfg{role = client},
    hs = #hs{pn_initial = #pn_space{largest_recv = Largest}},
    cid_pool_state = Pool
}) when Largest =/= undefined ->
    case lists:keyfind(0, #cid_entry.seq_num, quic_cid:peer_entries(Pool)) of
        #cid_entry{cid = SCID} -> false;
        #cid_entry{} -> true;
        false -> false
    end;
server_scid_changed(_Type, _SCID, _State) ->
    false.

%% Client side of compatible version negotiation: the first long-header
%% packet from the server carrying a version we offered (but did not
%% start with) moves the connection there. Only before the ServerHello
%% is processed; later mismatches are left to the normal decode path.
maybe_adopt_peer_version(
    Version,
    #state{
        version = Current,
        cfg = #conn_cfg{
            role = client
        },
        hs = #hs{
            tls_state = ?TLS_AWAITING_SERVER_HELLO
        }
    } = State
) when Version =/= Current ->
    case lists:member(Version, (State#state.cfg)#conn_cfg.supported_versions) of
        true -> switch_version(Version, State);
        false -> State
    end;
maybe_adopt_peer_version(_Version, State) ->
    State.

decode_long_header_type(Type, Data, FirstByte, Version, DCID, SCID, Rest3, State) ->
    case Type of
        initial ->
            decode_initial_packet(Data, FirstByte, DCID, SCID, Rest3, State);
        zero_rtt ->
            decode_zero_rtt_packet(Data, FirstByte, DCID, SCID, Rest3, State);
        handshake ->
            decode_handshake_packet(Data, FirstByte, DCID, SCID, Rest3, State);
        %% Retry (RFC 9000 Section 17.2.5)
        retry ->
            handle_retry_packet(Data, Version, SCID, Rest3, State);
        _ ->
            {error, unsupported_packet_type}
    end.

%% Version Negotiation (RFC 9000 §6.2). Version 0 in a long header: the
%% server does not speak the version we sent and lists what it does speak.
%% A server never receives one, and a client only acts on it before it has
%% processed any packet from this server; later ones are attacks or stale.
handle_version_negotiation(_DCID, _SCID, _Versions, #state{cfg = #conn_cfg{role = server}}) ->
    {error, unexpected_version_negotiation};
handle_version_negotiation(DCID, SCID, VersionsBin, State) ->
    case count(?C_PACKETS_RECEIVED, State) of
        0 -> handle_first_version_negotiation(DCID, SCID, VersionsBin, State);
        _ -> {error, late_version_negotiation}
    end.

handle_first_version_negotiation(DCID, _SCID, _Versions, #state{cfg = #conn_cfg{scid = Own}}) when
    DCID =/= Own
->
    {error, version_negotiation_cid_mismatch};
handle_first_version_negotiation(_DCID, SCID, _Versions, #state{
    cfg = #conn_cfg{original_dcid = Sent}
}) when
    SCID =/= Sent
->
    {error, version_negotiation_cid_mismatch};
handle_first_version_negotiation(_DCID, _SCID, VersionsBin, #state{version = Ours}) ->
    Versions = decode_versions(VersionsBin),
    case lists:member(Ours, Versions) of
        true ->
            %% RFC 9000 §6.2: a Version Negotiation offering the version we
            %% already sent is bogus; the server would have answered it.
            {error, version_negotiation_echoes_our_version};
        false ->
            %% Nothing to negotiate down to: this build speaks version 1
            %% only. Abandon the connection with the offered list rather
            %% than retransmitting the Initial until the timeout.
            ?LOG_DEBUG(
                #{what => version_negotiation, ours => Ours, offered => Versions},
                ?QUIC_LOG_META
            ),
            {error, {version_negotiation, Versions}}
    end.

%% Adopt the SCID of a peer Initial as our DCID, and record it as the peer's
%% sequence-0 CID: it counts against the active_connection_id_limit we
%% advertised (RFC 9000 §18.2). Only an Initial reaches here; a Retry SCID
%% carries no sequence number and is handled in handle_valid_retry/3.
adopt_peer_scid(PeerSCID, #state{dcid = <<>>} = State) ->
    %% Server, first client Initial.
    install_initial_peer_cid(PeerSCID, State);
adopt_peer_scid(PeerSCID, #state{dcid = DCID} = State) when
    DCID =:= (State#state.cfg)#conn_cfg.original_dcid; DCID =:= (State#state.hs)#hs.retry_scid
->
    %% Client, first server Initial, after a Retry or not.
    install_initial_peer_cid(PeerSCID, State);
adopt_peer_scid(_PeerSCID, State) ->
    State.

install_initial_peer_cid(PeerSCID, #state{cid_pool_state = Pool} = State) ->
    State#state{
        dcid = PeerSCID,
        cid_pool_state = quic_cid:set_initial_peer_cid(Pool, PeerSCID, undefined)
    }.

%% Version list of a Version Negotiation packet. A trailing partial entry
%% (a truncated or padded packet) is ignored.
decode_versions(<<Version:32, Rest/binary>>) -> [Version | decode_versions(Rest)];
decode_versions(_) -> [].

decode_initial_packet(FullPacket, FirstByte, _DCID, PeerSCID, Rest, State) ->
    <<_:8, PacketVersion:32, _/binary>> = FullPacket,
    case initial_keys_for_version(PacketVersion, State) of
        undefined ->
            {error, no_initial_keys};
        Keys ->
            decode_initial_with_keys(FullPacket, FirstByte, PeerSCID, Rest, Keys, State)
    end.

decode_initial_with_keys(FullPacket, FirstByte, PeerSCID, Rest, {ClientKeys, ServerKeys}, State) ->
    #state{cfg = #conn_cfg{role = Role}} = State,

    %% Select correct keys based on role:
    %% - Client receives from server -> use ServerKeys
    %% - Server receives from client -> use ClientKeys
    DecryptKeys =
        case Role of
            client -> ServerKeys;
            server -> ClientKeys
        end,

    %% Parse token and length. The server validates the token against
    %% its listener-wide secret (RFC 9000 §8.1) so it can mark the
    %% address as validated and skip a future retry. Validation
    %% outcomes are logged but do not yet gate connection creation —
    %% the listener-side retry emission is still a follow-up.
    {TokenLen, Rest2} = quic_varint:decode(Rest),
    <<Token:TokenLen/binary, Rest3/binary>> = Rest2,
    {PayloadLen, Rest4} = quic_varint:decode(Rest3),
    _ = maybe_validate_initial_token(Token, State),
    case Role =:= client andalso Token =/= <<>> of
        true ->
            %% RFC 9000 Section 17.2.2: a server Initial carries no token
            {error, server_initial_token};
        false ->
            %% Header ends here, payload starts
            HeaderLen = byte_size(FullPacket) - byte_size(Rest4),
            <<Header:HeaderLen/binary, Payload/binary>> = FullPacket,

            State1 = adopt_peer_scid(PeerSCID, State),

            %% Ensure we have enough data
            case byte_size(Payload) >= PayloadLen of
                true ->
                    <<EncryptedPayload:PayloadLen/binary, RemainingData/binary>> = Payload,
                    decrypt_packet(
                        initial,
                        Header,
                        FirstByte,
                        EncryptedPayload,
                        RemainingData,
                        DecryptKeys,
                        State1
                    );
                false ->
                    {error, incomplete_packet}
            end
    end.

decode_handshake_packet(FullPacket, FirstByte, _DCID, _SCID, Rest, State) ->
    case (State#state.hs)#hs.handshake_keys of
        undefined ->
            {error, no_handshake_keys};
        {ClientKeys, ServerKeys} ->
            %% Select correct keys based on role
            DecryptKeys =
                case (State#state.cfg)#conn_cfg.role of
                    client -> ServerKeys;
                    server -> ClientKeys
                end,
            %% Parse length
            {PayloadLen, Rest2} = quic_varint:decode(Rest),
            HeaderLen = byte_size(FullPacket) - byte_size(Rest2),
            <<Header:HeaderLen/binary, Payload/binary>> = FullPacket,

            case byte_size(Payload) >= PayloadLen of
                true ->
                    <<EncryptedPayload:PayloadLen/binary, RemainingData/binary>> = Payload,
                    decrypt_packet(
                        handshake,
                        Header,
                        FirstByte,
                        EncryptedPayload,
                        RemainingData,
                        DecryptKeys,
                        State
                    );
                false ->
                    {error, incomplete_packet}
            end
    end.

%% Decode 0-RTT packet (RFC 9001 Section 5.3)
%% Server uses early keys derived from client's PSK
decode_zero_rtt_packet(_FullPacket, _FirstByte, _DCID, _SCID, _Rest, #state{
    cfg = #conn_cfg{role = client}
}) ->
    %% Clients don't receive 0-RTT packets
    {error, unexpected_zero_rtt};
decode_zero_rtt_packet(_FullPacket, _FirstByte, _DCID, _SCID, _Rest, #state{
    hs = #hs{early_keys = undefined}
}) ->
    %% No early keys - can't decrypt 0-RTT
    {error, no_early_keys};
decode_zero_rtt_packet(
    FullPacket, FirstByte, _DCID, _SCID, Rest, #state{hs = #hs{early_keys = {EarlyKeys, _}}} = State
) ->
    %% Parse length
    {PayloadLen, Rest2} = quic_varint:decode(Rest),
    HeaderLen = byte_size(FullPacket) - byte_size(Rest2),
    <<Header:HeaderLen/binary, Payload/binary>> = FullPacket,

    case byte_size(Payload) >= PayloadLen of
        true ->
            <<EncryptedPayload:PayloadLen/binary, RemainingData/binary>> = Payload,
            decrypt_packet(
                zero_rtt, Header, FirstByte, EncryptedPayload, RemainingData, EarlyKeys, State
            );
        false ->
            {error, incomplete_packet}
    end.

%% Handle Retry packet (RFC 9000 Section 8.1, RFC 9001 Section 5.8)
%% A client receives a Retry when the server requests address validation.
handle_retry_packet(
    _FullPacket,
    _Version,
    _ServerSCID,
    _Rest,
    #state{cfg = #conn_cfg{role = server}}
) ->
    %% Servers don't receive Retry packets
    {error, unexpected_retry};
handle_retry_packet(
    _FullPacket,
    _Version,
    _ServerSCID,
    _Rest,
    #state{hs = #hs{retry_received = true}}
) ->
    %% RFC 9000 Section 17.2.5.2: MUST discard subsequent Retry packets
    {error, duplicate_retry};
handle_retry_packet(
    _FullPacket,
    _Version,
    _ServerSCID,
    _Rest,
    #state{hs = #hs{pn_initial = #pn_space{largest_recv = Largest}}}
) when Largest =/= undefined ->
    %% RFC 9000 Section 17.2.5.2: nor any after a server Initial
    {error, late_retry};
handle_retry_packet(
    _FullPacket,
    _Version,
    ServerSCID,
    _Rest,
    #state{cfg = #conn_cfg{original_dcid = ServerSCID}}
) ->
    %% RFC 9000 Section 17.2.5.1
    {error, retry_scid_is_our_dcid};
handle_retry_packet(
    FullPacket,
    Version,
    ServerSCID,
    Rest,
    #state{cfg = #conn_cfg{role = client, original_dcid = OriginalDCID}} = State
) ->
    %% Rest contains: Retry Token + Retry Integrity Tag (16 bytes at end)
    %% There's no length field, the entire remaining data is the token + tag
    RetryTokenAndTag = Rest,

    %% Verify the integrity tag (RFC 9001 Section 5.8)
    case quic_crypto:verify_retry_integrity_tag(OriginalDCID, FullPacket, Version) of
        true ->
            %% Extract the retry token (everything except last 16 bytes)
            TagLen = 16,
            case byte_size(RetryTokenAndTag) > TagLen of
                true ->
                    TokenLen = byte_size(RetryTokenAndTag) - TagLen,
                    <<RetryToken:TokenLen/binary, _IntegrityTag:TagLen/binary>> = RetryTokenAndTag,
                    handle_valid_retry(RetryToken, ServerSCID, State);
                false ->
                    {error, invalid_retry_token}
            end;
        false ->
            {error, retry_integrity_check_failed}
    end.

%% Process a valid Retry packet
handle_valid_retry(RetryToken, ServerSCID, State) ->
    %% RFC 9000 Section 8.1.2: Client MUST use the new SCID from the Retry
    %% as the DCID for subsequent packets
    %% Store retry_scid for later validation of transport params (RFC 9000 Section 7.3)
    State1 = State#state{
        dcid = ServerSCID,
        hs = (State#state.hs)#hs{
            retry_token = RetryToken,
            retry_received = true,
            retry_scid = ServerSCID
        }
    },

    %% Regenerate initial keys with the NEW DCID (ServerSCID) and current version
    {ClientKeys, ServerKeys} = derive_initial_keys(ServerSCID, State1#state.version),
    State2 = State1#state{hs = (State1#state.hs)#hs{initial_keys = {ClientKeys, ServerKeys}}},

    %% The Initial flight starts over at offset 0 with the same
    %% ClientHello (RFC 9000 Section 17.2.5.3), which is all the
    %% transcript holds before a server Initial.
    ClientHello = (State2#state.hs)#hs.tls_transcript,
    State3 = State2#state{
        hs = (State2#state.hs)#hs{
            crypto_offset = #{initial => 0, handshake => 0, app => 0}
        }
    },

    %% Reset packet number space for Initial
    {State4, EarlyData} = reset_initial_pn_space(State3),

    %% The retry_token field is now set, so send_initial_packet will use it
    State5 = replay_early_data(EarlyData, send_client_hello_flight(ClientHello, State4)),

    %% Return state with retry info, no frames to process
    {ok, retry_handled, [], <<>>, State5}.

%% Clear the Initial packet number space after a Retry. RFC 9000 §17.2.5.3:
%% the packet number keeps counting up, so the retried Initial is a new
%% packet to the server rather than a replay of the one it answered with the
%% Retry. Everything else in the space describes packets protected by the
%% keys we just replaced.
reset_initial_pn_space(#state{hs = #hs{pn_initial = #pn_space{next_pn = NextPN}}} = State) ->
    PNSpace = #pn_space{
        next_pn = NextPN,
        largest_recv = undefined,
        recv_time = undefined,
        ack_ranges = [],
        ack_eliciting_in_flight = 0
    },
    %% RFC 9002 Section 6.3: a Retry resets recovery and congestion state,
    %% including the timers. The Initial flight is rebuilt from the
    %% retained TLS state with the Retry token in it; the 0-RTT packets
    %% discarded here are returned to be sent again.
    cancel_timer(State#state.pto_timer),
    {NewLossState, Discarded} = quic_loss:reset_for_retry(
        State#state.loss_state, erlang:monotonic_time(millisecond)
    ),
    State1 = State#state{
        loss_state = NewLossState,
        cc_state = quic_cc:reset_for_retry(State#state.cc_state),
        pto_timer = undefined,
        pto_scheduled_at = undefined,
        pto_armed_at = undefined,
        hs = (State#state.hs)#hs{
            pn_initial = PNSpace
        }
    },
    {State1, maps:get(app, Discarded, [])}.

%% RFC 9000 Section 17.2.5.3: 0-RTT data a Retry discarded goes out again
%% as 0-RTT, to the new connection ID, under packet numbers that keep
%% climbing, after the new Initial. It is repaired like lost data (Section
%% 13.3): its flow-control credit was counted when it first went out.
replay_early_data([], State) ->
    State;
replay_early_data(Packets, State) ->
    Sent = lists:append([F || #sent_packet{frames = F} <- lists:keysort(#sent_packet.pn, Packets)]),
    Frames = repair_frames(Sent, State),
    case State#state.hs of
        #hs{early_keys = {EarlyKeys, _}} ->
            MaxPayload = get_max_stream_data_per_packet(State),
            send_zero_rtt_packets(pack_frames(Frames, MaxPayload), EarlyKeys, State);
        #hs{} ->
            hold_frames(Frames, State)
    end.

%% Check if a packet is a stateless reset (RFC 9000 Section 10.3)
check_stateless_reset(Data, _State) when byte_size(Data) < 21 ->
    %% Packet too small to be a stateless reset
    {error, decryption_failed};
check_stateless_reset(Data, #state{cid_pool_state = Pool, dcid = DCID}) ->
    %% Extract the last 16 bytes as potential reset token
    DataSize = byte_size(Data),
    TokenOffset = DataSize - 16,
    <<_:TokenOffset/binary, PotentialToken:16/binary>> = Data,

    %% Check against known reset tokens from peer's CIDs
    case quic_cid:find_reset_token_match(Pool, DCID, PotentialToken) of
        {ok, _CID} ->
            %% This is a stateless reset - signal connection termination
            {error, stateless_reset};
        not_found ->
            %% Not a stateless reset, just decryption failure
            {error, decryption_failed}
    end.

%% RFC 9001 §5.7: a server must not process 1-RTT packets before the
%% handshake completes. Acknowledging one would let the client consider
%% the handshake confirmed and drop its Handshake keys while our
%% Handshake flight is still unacknowledged.
decode_short_header_packet(
    _Data,
    #state{cfg = #conn_cfg{role = server}, hs = #hs{tls_state = TlsState}}
) when TlsState =/= ?TLS_HANDSHAKE_COMPLETE ->
    {error, handshake_incomplete};
decode_short_header_packet(Data, State) ->
    case State#state.app_keys of
        undefined ->
            %% No app keys yet: a stateless reset, or a 1-RTT packet that
            %% overtook the handshake.
            case check_stateless_reset(Data, State) of
                {error, decryption_failed} -> {error, no_app_keys};
                Other -> Other
            end;
        {ClientKeys, ServerKeys} ->
            %% Select correct keys based on role
            DecryptKeys =
                case (State#state.cfg)#conn_cfg.role of
                    client -> ServerKeys;
                    server -> ClientKeys
                end,
            %% Short header: first byte + DCID (our SCID that peer uses as their DCID)
            %% Short header packets don't have length field, so they consume all remaining data
            DCIDLen = byte_size((State#state.cfg)#conn_cfg.scid),
            <<FirstByte, DCID:DCIDLen/binary, EncryptedPayload/binary>> = Data,
            Header = <<FirstByte, DCID/binary>>,
            %% No remaining data after short header packet
            case decrypt_app_packet(Header, EncryptedPayload, DecryptKeys, State) of
                {error, decryption_failed} ->
                    ?LOG_DEBUG(#{what => short_header_decryption_failed}, ?QUIC_LOG_META),
                    %% Decryption failed - check if this is a stateless reset
                    check_stateless_reset(Data, State);
                {error, _} = Error ->
                    %% RFC 9000 Section 10.3.1: a reset too short for a
                    %% header-protection sample fails before decryption.
                    case check_stateless_reset(Data, State) of
                        {error, stateless_reset} = Reset -> Reset;
                        {error, decryption_failed} -> Error
                    end;
                {ok, _Type, _Frames, _Remaining, _NewState} = Result ->
                    Result;
                duplicate ->
                    {duplicate, <<>>};
                Other ->
                    Other
            end
    end.

%% Decrypt an application (1-RTT) packet with key phase handling
%% Uses 2-stage API: unprotect header to get key_phase, then decrypt with selected keys
decrypt_app_packet(Header, EncryptedPayload, CurrentKeys, State) ->
    %% Fast path: fused unprotect + PN reconstruction + AEAD open in
    %% one NIF call, valid only when no key update is in flight (the
    %% NIF bails to the generic path when the packet's phase bit
    %% differs from the current phase, and the generic path owns the
    %% RFC 9001 §6 phase-transition bookkeeping).
    Fused =
        case fused_decrypt_keys(CurrentKeys, State) of
            {ok, #crypto_keys{iv = FIV, cipher = FCipher} = FKeys} ->
                quic_aead_ctx:open_packet(
                    FCipher,
                    quic_aead_ctx:aead_key(FKeys),
                    FIV,
                    quic_aead_ctx:hp_key(FKeys),
                    get_largest_recv(app, State),
                    get_current_key_phase(State),
                    Header,
                    EncryptedPayload
                );
            no ->
                fallback
        end,
    case drop_unwanted(Fused, State) of
        duplicate ->
            duplicate;
        {ok, _PN0, FirstByte0, _Plaintext0} when ?SHORT_RESERVED_BITS(FirstByte0) ->
            {ok, app, [], <<>>, reserved_bits_close(app, State), processed};
        {ok, PN0, FirstByte0, Plaintext0} ->
            Now0 = erlang:monotonic_time(millisecond),
            StateF = record_app_recv(FirstByte0, PN0, State, Now0),
            case decode_and_process_streaming(app, Plaintext0, StateF) of
                {ok, NewState0, Frames0} ->
                    {ok, app, Frames0, <<>>, NewState0, processed};
                {error, Reason0} ->
                    {error, Reason0}
            end;
        error ->
            {error, decryption_failed};
        fallback ->
            decrypt_app_packet_slow(Header, EncryptedPayload, CurrentKeys, State)
    end.

%% The peer-direction keys for the fused path: only when no key update
%% is in flight, so a same-phase packet cannot carry phase-transition
%% side effects (select_decrypt_keys/2 handles those on the slow path).
%% A held previous generation also takes the slow path: its retirement
%% clock (RFC 9001 Section 6.5) starts at the first authenticated
%% packet under the new keys, which the generic path's opened_with/3
%% owns.
fused_decrypt_keys(CurrentKeys, #state{key_state = undefined}) ->
    {ok, CurrentKeys};
fused_decrypt_keys(_CurrentKeys, #state{
    key_state =
        #key_update_state{update_state = idle, current_keys = {CK, SK}, prev_keys = undefined},
    cfg = #conn_cfg{
        role = Role
    }
}) ->
    case Role of
        server -> {ok, CK};
        client -> {ok, SK}
    end;
fused_decrypt_keys(_CurrentKeys, _State) ->
    no.

%% The two-stage path: unprotect the header to learn the key phase,
%% select keys, then decrypt.
decrypt_app_packet_slow(Header, EncryptedPayload, CurrentKeys, State) ->
    %% The cipher must come from the negotiated keys: inferring it from
    %% the HP key length mistakes ChaCha20-Poly1305 for AES-256-GCM and
    %% drops every received 1-RTT packet on such connections.
    #crypto_keys{cipher = HpCipher} = CurrentKeys,
    HP = quic_aead_ctx:hp_key(CurrentKeys),
    PNOffset = byte_size(Header),

    %% Stage 1: Unprotect header to get key_phase and PN info
    case quic_aead:unprotect_short_header(HpCipher, HP, Header, EncryptedPayload, PNOffset) of
        {error, Reason} ->
            {error, Reason};
        {ok, KeyPhase, PNLen, TruncatedPN, UnprotectedHeader} ->
            %% Select keys based on key_phase. The candidate state may
            %% carry a key-update transition whose cleanup has not run:
            %% commit_key_selection/2 applies it below, only on the
            %% branches where the packet authenticated.
            PN0 = quic_aead:reconstruct_pn(get_largest_recv(app, State), TruncatedPN, PNLen),
            {DecryptKeys, State1, Retire} = select_decrypt_keys(KeyPhase, PN0, State),
            PeerDecryptKeys =
                case (State1#state.cfg)#conn_cfg.role of
                    % ClientKeys
                    server -> element(1, DecryptKeys);
                    % ServerKeys
                    client -> element(2, DecryptKeys)
                end,

            %% Stage 2: Decrypt with selected keys
            #crypto_keys{iv = IV, cipher = Cipher} = PeerDecryptKeys,
            Key = quic_aead_ctx:aead_key(PeerDecryptKeys),
            LargestRecv = get_largest_recv(app, State1),
            Opened = quic_aead:decrypt_short_payload(
                Cipher,
                Key,
                IV,
                UnprotectedHeader,
                PNLen,
                TruncatedPN,
                EncryptedPayload,
                LargestRecv
            ),
            <<UnprotectedFirstByte, _/binary>> = UnprotectedHeader,
            case drop_unwanted(Opened, State1) of
                duplicate ->
                    %% Nothing new authenticated: the candidate stays a
                    %% candidate and its cleanup does not run.
                    duplicate;
                {ok, _PN, _Plaintext} when ?SHORT_RESERVED_BITS(UnprotectedFirstByte) ->
                    %% An authenticated packet with corrupted reserved
                    %% bits: the transition it carried commits before
                    %% the close (RFC 9000 Section 17.3).
                    Committed = commit_key_selection(Retire, State1),
                    {ok, app, [], <<>>, reserved_bits_close(app, Committed), processed};
                {ok, PN, Plaintext} ->
                    Committed = commit_key_selection(Retire, State1),
                    case opened_with(DecryptKeys, PN, Committed) of
                        out_of_order ->
                            %% Authenticated but opened with keys it
                            %% must not use (RFC 9001 Section 6.4).
                            {ok, app, [], <<>>, key_update_close(Committed), processed};
                        {ok, State2} ->
                            %% Single monotonic_time sample shared by
                            %% recv_time and last_activity to save one BIF
                            %% call per received packet on the hot path.
                            Now = erlang:monotonic_time(millisecond),
                            State3 = record_app_recv(UnprotectedFirstByte, PN, State2, Now),
                            %% Use streaming decode for efficiency
                            case decode_and_process_streaming(app, Plaintext, State3) of
                                {ok, NewState, Frames} ->
                                    {ok, app, Frames, <<>>, NewState, processed};
                                {error, Reason} ->
                                    {error, Reason}
                            end
                    end;
                {error, decryption_failed} ->
                    {error, decryption_failed}
            end
    end.

%% RFC 9001 Section 6.4: a packet numbered above one opened with newer
%% keys must not open with older ones.
%%
%% The first clause is also the retirement trigger (Section 6.5): a
%% packet opened with the current keys while a previous generation is
%% still held is the first authenticated packet under those keys, so
%% the three-PTO clock for the old read keys starts here - after AEAD
%% succeeded, never from key selection alone. The deadline never
%% moves once armed; the fire handler re-arms an early delivery.
opened_with(
    Keys,
    PN,
    #state{
        key_state =
            #key_update_state{
                current_keys = Keys,
                recv_first_pn = undefined,
                prev_keys = PrevKeys
            } = KS,
        prev_keys_retire_timer = undefined,
        loss_state = LossState
    } = State
) when PrevKeys =/= undefined ->
    Now = erlang:monotonic_time(millisecond),
    Delay = 3 * quic_loss:base_pto(LossState),
    {ok, State#state{
        key_state = KS#key_update_state{recv_first_pn = PN},
        prev_keys_retire_deadline = Now + Delay,
        prev_keys_retire_timer = start_timer(Delay, prev_keys_retire_timeout)
    }};
opened_with(
    Keys,
    PN,
    #state{key_state = #key_update_state{current_keys = Keys, recv_first_pn = First} = KS} = State
) when First =:= undefined; PN < First ->
    {ok, State#state{key_state = KS#key_update_state{recv_first_pn = PN}}};
opened_with(Keys, PN, #state{
    key_state = #key_update_state{current_keys = Current, recv_first_pn = First}
}) when
    is_integer(First), PN > First, Keys =/= Current
->
    out_of_order;
opened_with(_Keys, _PN, State) ->
    {ok, State}.

key_update_close(State) ->
    close_with_error(
        level_for_close(app),
        transport,
        ?QUIC_KEY_UPDATE_ERROR,
        0,
        <<"packet opened with old keys after newer ones">>,
        State
    ).

%% Decrypt a long header packet (Initial/Handshake)
%% RemainingData is the data after this packet (for coalesced packets)
decrypt_packet(Level, Header, _FirstByte, EncryptedPayload, RemainingData, Keys, State) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = Keys,
    LargestRecv = get_largest_recv(Level, State),

    %% Unprotect and decrypt in single call
    Opened = quic_aead:unprotect_long_packet(
        Cipher, Key, IV, HP, Header, EncryptedPayload, LargestRecv
    ),
    case drop_duplicate(Opened, pn_space(Level, State)) of
        duplicate ->
            {duplicate, RemainingData};
        {error, Reason} ->
            {error, Reason};
        {ok, _PN, <<FirstByte, _/binary>>, _Plaintext} when FirstByte band 16#0c =/= 0 ->
            {ok, Level, [], RemainingData, reserved_bits_close(Level, State), processed};
        {ok, PN, _UnprotectedHeader, Plaintext} ->
            %% Track received packet number for ACK generation.
            %% Single monotonic_time sample shared by recv_time and
            %% last_activity.
            Now = erlang:monotonic_time(millisecond),
            State1 = record_received_pn(Level, PN, State, Now),
            State2 = update_last_activity(State1, Now),
            %% Use streaming decode for efficiency
            case decode_and_process_streaming(Level, Plaintext, State2) of
                {ok, NewState, Frames} ->
                    {ok, Level, Frames, RemainingData, NewState, processed};
                {error, Reason} ->
                    {error, Reason}
            end
    end.

%% Process decoded frames without re-enabling socket (for coalesced packets)
process_frames_noreenbl(_Level, [], State) ->
    State;
process_frames_noreenbl(Level, [Frame | Rest], State) ->
    NewState = process_frame_track_probing(Level, Frame, State),
    process_frames_noreenbl(Level, Rest, NewState).

%% Streaming decode and process - decodes and processes frames without building intermediate list
%% Returns {ok, State, FrameList} where FrameList is accumulated for qlog/ACK tracking
%% This is more efficient than decode_all + process_frames for typical packets
decode_and_process_streaming(Level, Plaintext, State) ->
    {ok, NewState, Frames} = decode_and_process_streaming(Level, Plaintext, State, []),
    {ok, packet_done(NewState), Frames}.

%% The PATH_CHALLENGE frames of a packet are answered (RFC 9000 Section
%% 8.2.2) all in one packet, so a packet draws at most one answer. A closing
%% connection answers none.
packet_done(#state{path_challenges = []} = State) ->
    State;
packet_done(#state{path_challenges = Cs, close_reason = undefined} = State) ->
    answer_path_challenges(lists:reverse(Cs), State#state{path_challenges = []});
packet_done(State) ->
    State#state{path_challenges = []}.

%% RFC 9000 Section 8.2.2: PATH_RESPONSE MUST be sent on the path where the
%% PATH_CHALLENGE was received (to the source address of that packet).
answer_path_challenges(
    Datas,
    #state{cfg = #conn_cfg{role = server}, current_packet_source = {_, _} = SourceAddr} = State
) ->
    case on_current_path(SourceAddr, State) of
        true -> send_path_response_to_addr(SourceAddr, Datas, State);
        false -> answer_probe_on_new_path(SourceAddr, Datas, State)
    end;
answer_path_challenges(Datas, #state{current_packet_source = {_, _} = SourceAddr} = State) ->
    send_path_response_to_addr(SourceAddr, Datas, State);
answer_path_challenges(Datas, #state{remote_addr = Addr} = State) ->
    %% A client in its handshake: it has one server address.
    send_path_response_to_addr(Addr, Datas, State).

decode_and_process_streaming(Level, <<>>, State, []) ->
    %% RFC 9000 Section 12.4: a packet with zero frames is a PROTOCOL_VIOLATION.
    ?LOG_DEBUG(
        #{what => packet_with_no_frames, level => Level}, ?QUIC_LOG_META
    ),
    NewState = close_with_error(
        level_for_close(Level),
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        0,
        <<"packet contained no frames">>,
        State
    ),
    {ok, NewState, []};
decode_and_process_streaming(_Level, <<>>, State, Acc) ->
    {ok, State, lists:reverse(Acc)};
decode_and_process_streaming(Level, Data, State, Acc) ->
    case decode_frame(Data) of
        {error, {unknown_frame_type, Type}} ->
            %% RFC 9000 Section 12.4: unknown frame type is FRAME_ENCODING_ERROR.
            ?LOG_DEBUG(
                #{what => unknown_frame_type, type => Type, level => Level}, ?QUIC_LOG_META
            ),
            ReasonBin = list_to_binary(io_lib:format("unknown frame type 0x~.16b", [Type])),
            NewState = close_with_error(
                level_for_close(Level),
                transport,
                ?QUIC_FRAME_ENCODING_ERROR,
                Type,
                ReasonBin,
                State
            ),
            {ok, NewState, lists:reverse(Acc)};
        {error, Reason} ->
            %% RFC 9000 §12.4: a malformed/truncated frame from an
            %% (authenticated) peer is a FRAME_ENCODING_ERROR, not a drop.
            ?LOG_DEBUG(
                #{what => frame_decode_error, reason => Reason, level => Level}, ?QUIC_LOG_META
            ),
            NewState = close_with_error(
                level_for_close(Level),
                transport,
                ?QUIC_FRAME_ENCODING_ERROR,
                0,
                <<"frame encoding error">>,
                State
            ),
            {ok, NewState, lists:reverse(Acc)};
        {padding, Rest} ->
            NewState = process_frame_track_probing(Level, padding, State),
            decode_and_process_streaming(Level, skip_padding(Rest), NewState, [padding | Acc]);
        {Frame, Rest} ->
            NewState =
                case datagram_too_large(Level, Frame, byte_size(Data) - byte_size(Rest), State) of
                    true -> send_protocol_violation(<<"DATAGRAM frame too large">>, State);
                    false -> process_frame_track_probing(Level, Frame, State)
                end,
            decode_and_process_streaming(Level, Rest, NewState, [Frame | Acc])
    end.

%% A padded Initial carries about a thousand PADDING frames, one byte
%% each; a run is handled as one.
skip_padding(<<0, Rest/binary>>) -> skip_padding(Rest);
skip_padding(Rest) -> Rest.

%% RFC 9221 Section 3: a DATAGRAM frame of Size bytes, type and length
%% included, larger than the max_datagram_frame_size we sent.
datagram_too_large(
    Level, {Type, _}, Size, #state{cfg = #conn_cfg{max_datagram_frame_size_local = Max}}
) when
    (Level =:= app orelse Level =:= zero_rtt) andalso
        (Type =:= datagram orelse Type =:= datagram_with_length) andalso Max > 0
->
    Size > Max;
datagram_too_large(_Level, _Frame, _Size, _State) ->
    false.

%% quic_frame:decode/1 raises on a frame cut short by the end of the
%% packet.
decode_frame(Data) ->
    try
        quic_frame:decode(Data)
    catch
        error:Reason -> {error, {malformed, Reason}};
        throw:Reason -> {error, {malformed, Reason}}
    end.

stream_count_close(State) ->
    close_with_error(
        app, transport, ?QUIC_FRAME_ENCODING_ERROR, 0, <<"stream count above 2^60">>, State
    ).

%% Map a packet-processing level atom to the level atom expected by
%% close_with_error/6. Initial and Handshake packets emit CLOSE at their own
%% level; 1-RTT (app) packets emit at app level.
level_for_close(initial) -> initial;
level_for_close(handshake) -> handshake;
level_for_close(app) -> app;
level_for_close(_) -> app.

%% @doc Process a frame and track if it's a non-probing frame.
%% RFC 9000 Section 9.1: Only packets containing non-probing frames trigger migration.
-spec process_frame_track_probing(atom(), term(), #state{}) -> #state{}.
process_frame_track_probing(Level, Frame, State) ->
    case frame_permitted(Level, Frame) of
        true ->
            case stream_frame_violation(Frame, State) of
                none -> track_and_process_frame(Level, Frame, State);
                {StreamId, Reason} -> stream_state_error_close(StreamId, Reason, State)
            end;
        false ->
            close_with_error(
                level_for_close(Level),
                transport,
                ?QUIC_PROTOCOL_VIOLATION,
                0,
                <<"frame not permitted in this packet type">>,
                State
            )
    end.

%% RFC 9000 Section 12.4, Table 3: the frames each packet type may carry.
%% Every frame may appear in 1-RTT.
frame_permitted(Level, Frame) when Level =:= initial; Level =:= handshake ->
    case Frame of
        padding -> true;
        ping -> true;
        {ack, _, _, _} -> true;
        {crypto, _, _} -> true;
        {connection_close, transport, _, _, _} -> true;
        _ -> false
    end;
frame_permitted(zero_rtt, Frame) ->
    case Frame of
        {ack, _, _, _} -> false;
        {crypto, _, _} -> false;
        {new_token, _} -> false;
        {path_response, _} -> false;
        handshake_done -> false;
        %% draft-ietf-quic-ack-frequency-14 Section 3: never in 0-RTT
        {ack_frequency, _, _, _, _} -> false;
        immediate_ack -> false;
        _ -> true
    end;
frame_permitted(_Level, _Frame) ->
    true.

%% RFC 9000 Sections 19.4, 19.5, 19.8, 19.10 and 19.13: the stream frames a
%% peer may not send for a stream only we send on, one only it sends on,
%% or one of ours not yet opened.
stream_frame_violation({reset_stream, StreamId, _, _}, State) ->
    sending_side_violation(StreamId, State);
stream_frame_violation({stream_data_blocked, StreamId, _}, State) ->
    sending_side_violation(StreamId, State);
stream_frame_violation({reset_stream_at, StreamId, _, _, _}, State) ->
    sending_side_violation(StreamId, State);
stream_frame_violation({stream, StreamId, _, _, _}, State) ->
    sending_side_violation(StreamId, State);
stream_frame_violation({Type, StreamId, _}, State) when
    Type =:= stop_sending; Type =:= max_stream_data
->
    receiving_side_violation(StreamId, State);
stream_frame_violation(_Frame, _State) ->
    none.

%% Frames from the sending side of a stream: the peer must be able to send on it.
sending_side_violation(StreamId, State) ->
    case is_unidirectional(StreamId) andalso is_locally_initiated(StreamId, State) of
        true -> {StreamId, <<"frame for a send-only stream">>};
        false -> unopened_local_violation(StreamId, State)
    end.

%% Frames from the receiving side of a stream: we must be able to send on it.
receiving_side_violation(StreamId, State) ->
    case is_unidirectional(StreamId) andalso not is_locally_initiated(StreamId, State) of
        true -> {StreamId, <<"frame for a receive-only stream">>};
        false -> unopened_local_violation(StreamId, State)
    end.

unopened_local_violation(StreamId, State) ->
    Next =
        case is_unidirectional(StreamId) of
            true -> State#state.next_stream_id_uni;
            false -> State#state.next_stream_id_bidi
        end,
    Unopened = StreamId >= Next orelse lists:member(StreamId, State#state.rejected_stream_ids),
    case is_locally_initiated(StreamId, State) andalso Unopened of
        true -> {StreamId, <<"frame for an unopened local stream">>};
        false -> none
    end.

track_and_process_frame(Level, Frame, State) ->
    %% Update has_non_probing_frame flag if this is a non-probing frame
    State1 =
        case State#state.has_non_probing_frame of
            true ->
                %% Already set, skip check
                State;
            false ->
                case is_probing_frame(Frame) of
                    true -> State;
                    false -> State#state{has_non_probing_frame = true}
                end
        end,
    %% 0-RTT shares the application packet number space and frame
    %% semantics with 1-RTT (RFC 9001 §5.7). Dispatch its frames at the
    %% app level so STREAM and flow-control frames are handled rather than
    %% dropped by the catch-all clause.
    process_frame(frame_dispatch_level(Level), Frame, State1).

frame_dispatch_level(zero_rtt) -> app;
frame_dispatch_level(Level) -> Level.

next_pn(initial, #state{hs = #hs{pn_initial = #pn_space{next_pn = PN}}}) -> PN;
next_pn(handshake, #state{hs = #hs{pn_handshake = #pn_space{next_pn = PN}}}) -> PN;
next_pn(app, #state{pn_app = #pn_space{next_pn = PN}}) -> PN.

%% Process individual frames
process_frame(_Level, padding, State) ->
    State;
process_frame(_Level, ping, State) ->
    %% Should trigger ACK
    State;
process_frame(Level, {crypto, Offset, Data}, State) ->
    case
        crypto_level_closed(Level, State) andalso
            Offset + byte_size(Data) > maps:get(Level, (State#state.hs)#hs.crypto_offset, 0)
    of
        true ->
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION,
                <<"CRYPTO data past the end of a previous encryption level">>,
                State
            );
        false ->
            buffer_crypto_data(Level, Offset, Data, State)
    end;
process_frame(Level, {ack, Ranges, AckDelay, _ECN}, State0) ->
    %% Process ACK - update loss detection and congestion control
    State = note_app_limited(State0),
    #state{loss_state = LossState, cc_state = CCState} = State,

    %% Ranges is the codec's [{LargestAcked, FirstRange} | [{Gap, Range}]]
    NextPN = next_pn(Level, State),
    NegativePN = quic_ack:acks_negative_pn(Ranges),
    case Ranges of
        [] ->
            State;
        _ when NegativePN ->
            %% RFC 9000 Section 19.3.1
            close_with_transport_error(
                ?QUIC_FRAME_ENCODING_ERROR, <<"ACK below packet number 0">>, State
            );
        [{LargestAcked, _} | _] when LargestAcked >= NextPN ->
            %% RFC 9000 Section 13.1
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION, <<"ACK for a packet not sent">>, State
            );
        [{LargestAcked, _} | _] ->
            %% Convert ranges to ACK frame format for quic_loss
            %% quic_loss expects {ack, LargestAcked, AckDelay, FirstRange, AckRanges}
            {FirstRange, RestRanges} = quic_ack:ranges_to_ack_format(Ranges),
            AckFrame = {ack, LargestAcked, AckDelay, FirstRange, RestRanges},

            Now = erlang:monotonic_time(millisecond),
            {NewLossState0, AckedPackets, LostPackets, AckMeta} =
                quic_loss:on_ack_received(Level, LossState, AckFrame, Now),
            NewLossState = keep_unvalidated_backoff(
                Level, LossState, NewLossState0, State
            ),
            %% Use pre-computed metadata from quic_loss (avoids redundant scanning)
            AckedBytes = maps:get(acked_bytes, AckMeta, 0),
            LargestAckedSentTime = maps:get(largest_acked_sent_time, AckMeta, Now),
            HasInFlight = maps:get(has_in_flight, AckMeta, false),
            LostBytes = maps:get(lost_bytes, AckMeta, 0),
            LargestLostSentTime = maps:get(largest_lost_sent_time, AckMeta, undefined),
            bump_packets_lost(LostPackets, State),

            %% RFC 9002 Appendix A.7: the losses this ACK reveals, then
            %% the packets it acknowledges. Every loss behind the last
            %% window cut was only reordered: undo the cut before all of
            %% them. ECN counts are ignored: we never send ECT, so they
            %% cannot pass validation (RFC 9000 Section 13.4.2.1).
            CCState2 =
                case AckMeta of
                    #{spurious_congestion := true} ->
                        quic_cc:on_spurious_congestion(CCState);
                    _ ->
                        CCState
                end,
            {CCState4, Persistent} = cc_after_loss(
                Level, CCState2, LostBytes, LargestLostSentTime, LostPackets, NewLossState
            ),
            NewLossState2 = after_persistent_congestion(Persistent, NewLossState),
            %% Only in-flight packets move the window (RFC 9002 Appendix B.5).
            CCState5 = cc_after_ack(
                CCState4,
                AckedBytes,
                LargestAckedSentTime,
                HasInFlight,
                AckedPackets,
                Level,
                NewLossState
            ),

            %% Update pacing rate based on new RTT estimate (RFC 9002 Section 7.7)
            %% Only update pacing when we have a real RTT sample to avoid
            %% using the default 100ms RTT which causes excessive pacing delays
            CCState6 =
                case quic_rtt:has_sample(quic_loss:rtt(NewLossState)) of
                    true ->
                        SmoothedRTT = quic_rtt:smoothed(quic_loss:rtt(NewLossState)),
                        quic_cc:update_pacing_rate(CCState5, SmoothedRTT);
                    false ->
                        CCState5
                end,

            State1 = State#state{
                loss_state = NewLossState2,
                cc_state = CCState6,
                pto_dirty = true
            },

            %% Emit qlog packets_acked event
            RTTSample =
                case AckedPackets of
                    [] -> undefined;
                    _ -> Now - LargestAckedSentTime
                end,
            ?QLOG_EMIT_PACKETS_ACKED(
                (State1#state.cfg)#conn_cfg.qlog_ctx,
                [P#sent_packet.pn || P <- AckedPackets],
                #{rtt_sample => RTTSample}
            ),

            %% Emit qlog packet_lost events
            lists:foreach(
                fun(#sent_packet{pn = LostPN}) ->
                    ?QLOG_EMIT_PACKET_LOST((State1#state.cfg)#conn_cfg.qlog_ctx, #{
                        packet_number => LostPN,
                        reason => timeout
                    })
                end,
                LostPackets
            ),

            LateAcked = maps:get(late_acked, AckMeta, []),
            case Level of
                app ->
                    Spurious = maps:get(spurious_congestion, AckMeta, false),
                    app_ack_tail(AckedPackets, LostPackets, LateAcked, Spurious, State1);
                _ ->
                    handshake_ack_tail(Level, LostPackets, LateAcked, State1)
            end
        %% close outer case (Ranges)
    end;
%% HANDSHAKE_DONE: Server confirms handshake complete
%% RFC 9000 Section 19.20: Only server can send, only in 1-RTT (app level)
process_frame(app, handshake_done, #state{cfg = #conn_cfg{role = client}} = State0) ->
    %% Handshake confirmed (RFC 9001 §4.1.2): the retained Finished flight
    %% is done.
    maybe_probe_preferred_address(confirm_handshake(clear_hs_flight(State0)));
process_frame(app, handshake_done, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% RFC 9000 §19.20: clients MUST NOT send HANDSHAKE_DONE.
    ?LOG_DEBUG(
        #{what => invalid_handshake_done_frame, reason => server_received}, ?QUIC_LOG_META
    ),
    close_with_error(
        app,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        0,
        <<"HANDSHAKE_DONE received by server">>,
        State
    );
process_frame(Level, handshake_done, State) when Level =/= app ->
    %% RFC 9000 §19.20: HANDSHAKE_DONE MUST be sent in a 1-RTT packet.
    ?LOG_DEBUG(#{what => invalid_handshake_done_level, level => Level}, ?QUIC_LOG_META),
    close_with_error(
        level_for_close(Level),
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        0,
        <<"HANDSHAKE_DONE at wrong encryption level">>,
        State
    );
process_frame(app, {stream, StreamId, Offset, Data, Fin}, State) ->
    process_stream_data(StreamId, Offset, Data, Fin, State);
%% MAX_DATA: Peer is increasing connection-level flow control limit
%% RFC 9000 Section 19.9: MAX_DATA is only allowed in 1-RTT packets
process_frame(app, {max_data, MaxData}, #state{max_data_remote = Current} = State) ->
    case MaxData > Current of
        true ->
            %% Limit increased - try to drain queued data
            State1 = State#state{max_data_remote = MaxData},
            State2 = process_send_queue(State1),
            %% Event-driven flush: flush batch and timers after flow control opens
            flush_event(State2, event);
        false ->
            %% Monotonic: ignore if not increasing (per RFC 9000)
            State
    end;
process_frame(Level, {max_data, _}, State) when Level =/= app ->
    %% Protocol violation: MAX_DATA only allowed in 1-RTT packets
    ?LOG_DEBUG(#{what => invalid_max_data_level, level => Level}, ?QUIC_LOG_META),
    close_with_error(
        Level,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        ?FRAME_MAX_DATA,
        <<"MAX_DATA outside 1-RTT">>,
        State
    );
%% MAX_STREAM_DATA: Peer is increasing stream-level flow control limit
%% RFC 9000 Section 19.10: MAX_STREAM_DATA is only allowed in 1-RTT packets
%% Receipt opens the stream (Section 3.2).
process_frame(
    app,
    {max_stream_data, StreamId, MaxData},
    #state{owner = Owner, streams = Streams} = State
) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_max_data = Current} = Stream} ->
            ?LOG_DEBUG(
                #{
                    what => received_max_stream_data,
                    stream_id => StreamId,
                    new_limit => MaxData,
                    current_limit => Current,
                    will_update => MaxData > Current
                },
                ?QUIC_LOG_META
            ),
            case MaxData > Current of
                true ->
                    NewStream = Stream#stream_state{send_max_data = MaxData},
                    State1 = State#state{
                        streams = maps:put(StreamId, NewStream, Streams),
                        send_waiting = quic_stream_queue:unblock(
                            StreamId, MaxData, State#state.send_waiting
                        )
                    },
                    %% Limit increased - try to drain queued data
                    State2 = process_send_queue(State1),
                    %% Event-driven flush: flush batch and timers after stream flow control opens
                    flush_event(State2, event);
                false ->
                    %% Monotonic: ignore if not increasing
                    State
            end;
        error ->
            case is_reclaimed_frame(StreamId, State) of
                true ->
                    %% Late MAX_STREAM_DATA for an already-reclaimed stream; ignore.
                    State;
                false ->
                    case exceeds_stream_limit(StreamId, State) of
                        true ->
                            stream_limit_close(State);
                        false ->
                            Owner ! {quic, self(), {stream_opened, StreamId}},
                            #stream_state{send_max_data = Initial} =
                                NewStream = new_peer_stream(StreamId, State),
                            State#state{
                                streams = maps:put(
                                    StreamId,
                                    NewStream#stream_state{send_max_data = max(Initial, MaxData)},
                                    Streams
                                )
                            }
                    end
            end
    end;
process_frame(Level, {max_stream_data, _, _}, State) when Level =/= app ->
    %% Protocol violation: MAX_STREAM_DATA only allowed in 1-RTT packets
    ?LOG_DEBUG(#{what => invalid_max_stream_data_level, level => Level}, ?QUIC_LOG_META),
    close_with_error(
        Level,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        ?FRAME_MAX_STREAM_DATA,
        <<"MAX_STREAM_DATA outside 1-RTT">>,
        State
    );
%% RFC 9000 Section 4.6: a stream count above 2^60 allows stream IDs no
%% varint can carry.
process_frame(app, {max_streams, _Dir, Count}, State) when Count > 1 bsl 60 ->
    stream_count_close(State);
process_frame(app, {streams_blocked, _Dir, Count}, State) when Count > 1 bsl 60 ->
    stream_count_close(State);
%% MAX_STREAMS: Peer is increasing the number of streams we can open
%% RFC 9000 Section 19.11: MAX_STREAMS is only allowed in 1-RTT packets
process_frame(app, {max_streams, bidi, Max}, #state{max_streams_bidi_remote = Current} = State) ->
    case Max > Current of
        true ->
            maybe_notify_streams_available(bidi, State#state{max_streams_bidi_remote = Max});
        false ->
            State
    end;
process_frame(app, {max_streams, uni, Max}, #state{max_streams_uni_remote = Current} = State) ->
    case Max > Current of
        true ->
            maybe_notify_streams_available(uni, State#state{max_streams_uni_remote = Max});
        false ->
            State
    end;
process_frame(Level, {max_streams, Dir, _}, State) when Level =/= app ->
    %% Protocol violation: MAX_STREAMS only allowed in 1-RTT packets
    ?LOG_DEBUG(#{what => invalid_max_streams_level, level => Level}, ?QUIC_LOG_META),
    FrameType =
        case Dir of
            bidi -> ?FRAME_MAX_STREAMS_BIDI;
            uni -> ?FRAME_MAX_STREAMS_UNI
        end,
    close_with_error(
        Level,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        FrameType,
        <<"MAX_STREAMS outside 1-RTT">>,
        State
    );
%% PATH_CHALLENGE: answered with the packet's other challenges once the
%% packet has been read (packet_done/1).
process_frame(app, {path_challenge, ChallengeData}, #state{path_challenges = Cs} = State) ->
    case length(Cs) < ?MAX_PATH_RESPONSES of
        true -> State#state{path_challenges = [ChallengeData | Cs]};
        false -> State
    end;
%% PATH_RESPONSE: Response to our PATH_CHALLENGE
process_frame(app, {path_response, ResponseData}, State) ->
    handle_path_response(ResponseData, State);
%% NEW_CONNECTION_ID: Peer is providing a new CID for us to use
process_frame(app, {new_connection_id, SeqNum, RetirePrior, CID, ResetToken}, State) ->
    handle_new_connection_id(SeqNum, RetirePrior, CID, ResetToken, State);
%% RETIRE_CONNECTION_ID: Peer is retiring one of our CIDs
process_frame(app, {retire_connection_id, SeqNum}, State) ->
    handle_retire_connection_id(SeqNum, State);
process_frame(_Level, {connection_close, Type, Code, FrameType, ReasonPhrase}, State) ->
    %% Preserve peer error details for owner notification
    CloseReason =
        case Type of
            application ->
                {peer_closed, application, Code, ReasonPhrase};
            transport ->
                {peer_closed, transport, Code, FrameType, ReasonPhrase}
        end,
    State#state{close_reason = CloseReason};
%% RESET_STREAM: Peer is aborting a stream they initiated or we initiated for sending
%% RFC 9000 Section 19.4
process_frame(
    app,
    {reset_stream, StreamId, ErrorCode, FinalSize},
    #state{streams = Streams} = State
) ->
    %% RFC 9000 Section 4.5: Validate final size against any previously known value
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{final_size = ExistingFinalSize}} when
            ExistingFinalSize =/= undefined andalso ExistingFinalSize =/= FinalSize
        ->
            %% FINAL_SIZE_ERROR: RESET_STREAM has different final size than previously known
            ?LOG_DEBUG(
                #{
                    what => final_size_error,
                    stream_id => StreamId,
                    existing => ExistingFinalSize,
                    reset_stream => FinalSize
                },
                ?QUIC_LOG_META
            ),
            close_with_transport_error(
                ?QUIC_FINAL_SIZE_ERROR, <<"RESET_STREAM final size mismatch">>, State
            );
        {ok, #stream_state{recv_offset = Received, recv_highest = Highest}} when
            FinalSize < Received orelse FinalSize < Highest
        ->
            %% RFC 9000 Section 4.5: below data already received
            close_with_transport_error(
                ?QUIC_FINAL_SIZE_ERROR, <<"RESET_STREAM final size below received data">>, State
            );
        {ok, #stream_state{recv_max_data = Limit}} when FinalSize > Limit ->
            %% RFC 9000 Section 4.1: beyond the stream's flow control limit
            close_with_transport_error(
                ?QUIC_FLOW_CONTROL_ERROR, <<"RESET_STREAM final size above limit">>, State
            );
        {ok, #stream_state{recv_reset_at = R, recv_reset_error = Code}} when
            R =/= undefined andalso Code =/= ErrorCode
        ->
            %% draft-ietf-quic-reliable-stream-reset-11 Section 5.2
            close_with_transport_error(
                ?QUIC_STREAM_STATE_ERROR, <<"RESET_STREAM error_code changed">>, State
            );
        {ok, #stream_state{recv_done = true, final_size = FinalSize}} ->
            State;
        {ok, Stream} ->
            case reset_size_error(Stream, FinalSize, State) of
                ok -> accept_reset_stream(Stream, StreamId, ErrorCode, FinalSize, State);
                {Code, Reason} -> close_with_transport_error(Code, Reason, State)
            end;
        error ->
            reset_unseen_stream(StreamId, ErrorCode, FinalSize, State)
    end;
%% We always advertise min_ack_delay (draft-ietf-quic-ack-frequency-14 Section 3).
process_frame(app, {ack_frequency, Seq, Threshold, Delay, Reordering}, State) ->
    apply_ack_frequency(Seq, Threshold, Delay, Reordering, State);
%% Section 5: ACK the packet carrying it at once.
process_frame(app, immediate_ack, State) ->
    State#state{last_recv_trigger = reordered};
%% Without our reset_stream_at transport parameter the frame type is
%% unknown on this connection (RFC 9000 Section 12.4).
process_frame(
    app,
    {reset_stream_at, _, _, _, _},
    #state{cfg = #conn_cfg{reset_stream_at_enabled = false}} = State
) ->
    close_with_error(
        app,
        transport,
        ?QUIC_FRAME_ENCODING_ERROR,
        ?FRAME_RESET_STREAM_AT,
        <<"RESET_STREAM_AT not negotiated">>,
        State
    );
%% RESET_STREAM_AT: Peer is aborting a stream with reliable delivery guarantee
%% draft-ietf-quic-reliable-stream-reset-11 Section 4
process_frame(
    app,
    {reset_stream_at, StreamId, ErrorCode, FinalSize, ReliableSize},
    #state{owner = Owner, streams = Streams} = State
) ->
    %% Validate: ReliableSize <= FinalSize (FRAME_ENCODING_ERROR per spec)
    case ReliableSize > FinalSize of
        true ->
            close_with_transport_error(
                ?QUIC_FRAME_ENCODING_ERROR, <<"RESET_STREAM_AT reliable_size > final_size">>, State
            );
        false ->
            case maps:find(StreamId, Streams) of
                {ok, #stream_state{final_size = ExistingFinalSize}} when
                    ExistingFinalSize =/= undefined andalso ExistingFinalSize =/= FinalSize
                ->
                    %% draft-ietf-quic-reliable-stream-reset-11 Section 5.2
                    close_with_transport_error(
                        ?QUIC_FINAL_SIZE_ERROR, <<"RESET_STREAM_AT final_size changed">>, State
                    );
                {ok, #stream_state{recv_reset_error = ExistingError}} when
                    ExistingError =/= undefined andalso ExistingError =/= ErrorCode
                ->
                    %% STREAM_STATE_ERROR: ErrorCode changed
                    close_with_transport_error(
                        ?QUIC_STREAM_STATE_ERROR, <<"RESET_STREAM_AT error_code changed">>, State
                    );
                {ok, #stream_state{recv_reset_error = Code} = Stream} when Code =/= undefined ->
                    lower_recv_reset_at(StreamId, ReliableSize, Stream, State);
                {ok, Stream} ->
                    case reset_size_error(Stream, FinalSize, State) of
                        {Code, Reason} ->
                            close_with_transport_error(Code, Reason, State);
                        ok ->
                            %% Valid RESET_STREAM_AT - update stream state. The recv side
                            %% is terminal once the reliable bytes are already delivered.
                            Delivered = Stream#stream_state.recv_offset >= ReliableSize,
                            {Reset, StateFl0} = release_done_recv_buffer(
                                Stream#stream_state{
                                    state = reset,
                                    final_size = FinalSize,
                                    recv_reset_at = ReliableSize,
                                    recv_reset_error = ErrorCode,
                                    recv_done = Delivered orelse Stream#stream_state.recv_done,
                                    recv_highest = FinalSize
                                },
                                flush_pending_delivery(State)
                            ),
                            NewStreams = maps:put(StreamId, Reset, Streams),
                            %% Notify owner - same message as RESET_STREAM
                            StateFl = notify_stream_reset(
                                StreamId, ErrorCode, FinalSize, StateFl0
                            ),
                            maybe_reclaim_stream(
                                StreamId,
                                account_reset_stream_at(
                                    Stream, FinalSize, StateFl#state{streams = NewStreams}
                                )
                            )
                    end;
                error ->
                    case is_reclaimed_frame(StreamId, State) of
                        true ->
                            %% Late RESET_STREAM_AT for an already-reclaimed stream; ignore.
                            State;
                        false ->
                            case exceeds_stream_limit(StreamId, State) of
                                true ->
                                    stream_limit_close(State);
                                false ->
                                    %% Unknown stream - notify owner and create minimal state.
                                    %% A fresh stream has recv_offset 0, so the recv side is
                                    %% terminal immediately only when ReliableSize is 0.
                                    NewStream = new_peer_stream(StreamId, State),
                                    case reset_size_error(NewStream, FinalSize, State) of
                                        {Code, Reason} ->
                                            close_with_transport_error(Code, Reason, State);
                                        ok ->
                                            Owner ! {quic, self(), {stream_opened, StreamId}},
                                            NewStreams = maps:put(
                                                StreamId,
                                                NewStream#stream_state{
                                                    state = reset,
                                                    final_size = FinalSize,
                                                    recv_reset_at = ReliableSize,
                                                    recv_reset_error = ErrorCode,
                                                    recv_done = (ReliableSize =:= 0),
                                                    recv_highest = FinalSize
                                                },
                                                Streams
                                            ),
                                            StateFl = notify_stream_reset(
                                                StreamId,
                                                ErrorCode,
                                                FinalSize,
                                                flush_pending_delivery(State)
                                            ),
                                            maybe_reclaim_stream(
                                                StreamId,
                                                account_reset_stream_at(
                                                    NewStream,
                                                    FinalSize,
                                                    StateFl#state{streams = NewStreams}
                                                )
                                            )
                                    end
                            end
                    end
            end
    end;
%% A repeated STOP_SENDING changes nothing (RFC 9000 Sections 3.1 and 3.5).
process_frame(
    app,
    {stop_sending, StreamId, _ErrorCode},
    #state{streams = Streams} = State
) when (map_get(StreamId, Streams))#stream_state.stop_sending_received ->
    State;
%% STOP_SENDING: Peer wants us to stop sending on a stream
%% RFC 9000 Section 19.5
process_frame(
    app,
    {stop_sending, StreamId, ErrorCode},
    #state{owner = Owner, streams = Streams} = State
) ->
    case is_reclaimed_frame(StreamId, State) of
        true ->
            %% Late STOP_SENDING for an already-reclaimed stream; ignore.
            State;
        false ->
            case
                (not maps:is_key(StreamId, Streams)) andalso exceeds_stream_limit(StreamId, State)
            of
                true ->
                    stream_limit_close(State);
                false ->
                    %% Clear any queued data for this stream and mark as stopped
                    NewStreams =
                        case maps:find(StreamId, Streams) of
                            {ok, Stream} ->
                                maps:put(
                                    StreamId,
                                    Stream#stream_state{
                                        state = stopped,
                                        stop_sending_received = true,
                                        % Clear queued data
                                        send_buffer = []
                                    },
                                    Streams
                                );
                            error ->
                                Owner ! {quic, self(), {stream_opened, StreamId}},
                                NewStream = new_peer_stream(StreamId, State),
                                maps:put(
                                    StreamId,
                                    NewStream#stream_state{
                                        state = stopped, stop_sending_received = true
                                    },
                                    Streams
                                )
                        end,
                    %% Notify owner - they should stop sending and may send RESET_STREAM
                    State1 = to_owner({stop_sending, StreamId, ErrorCode}, State),
                    %% The reset drops from the send queue what it does not keep reliable.
                    answer_stop_sending(StreamId, ErrorCode, Streams, State1#state{
                        streams = NewStreams
                    })
            end
    end;
%% STREAM_DATA_BLOCKED: Peer is blocked by stream-level flow control
%% RFC 9000 Section 19.13: Receipt opens the stream (Section 3.2)
process_frame(
    app,
    {stream_data_blocked, StreamId, _Limit},
    #state{owner = Owner, streams = Streams} = State
) ->
    case maps:is_key(StreamId, Streams) of
        true ->
            %% Stream already exists, nothing to do (informational frame)
            State;
        false ->
            case is_reclaimed_frame(StreamId, State) of
                true ->
                    %% Late STREAM_DATA_BLOCKED for an already-reclaimed stream; ignore.
                    State;
                false ->
                    case exceeds_stream_limit(StreamId, State) of
                        true ->
                            stream_limit_close(State);
                        false ->
                            %% New stream from peer - notify owner
                            Owner ! {quic, self(), {stream_opened, StreamId}},
                            NewStream = new_peer_stream(StreamId, State),
                            State#state{streams = maps:put(StreamId, NewStream, Streams)}
                    end
            end
    end;
%% DATA_BLOCKED: Peer is blocked by connection-level flow control (informational)
%% RFC 9000 Section 19.12: DATA_BLOCKED is only allowed in 1-RTT packets
process_frame(app, {data_blocked, _Limit}, State) ->
    %% Informational - no action needed
    State;
process_frame(Level, {data_blocked, _}, State) when Level =/= app ->
    %% Protocol violation: DATA_BLOCKED only allowed in 1-RTT packets
    ?LOG_DEBUG(#{what => invalid_data_blocked_level, level => Level}, ?QUIC_LOG_META),
    close_with_error(
        Level,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        ?FRAME_DATA_BLOCKED,
        <<"DATA_BLOCKED outside 1-RTT">>,
        State
    );
%% DATAGRAM frames (RFC 9221)
%% RFC 9221: MUST terminate with PROTOCOL_VIOLATION if receiving DATAGRAM
%% without having advertised support (max_datagram_frame_size = 0)
process_frame(
    app, {datagram, _Data}, #state{cfg = #conn_cfg{max_datagram_frame_size_local = 0}} = State
) ->
    send_protocol_violation(<<"unexpected DATAGRAM frame">>, State);
process_frame(
    app,
    {datagram_with_length, _Data},
    #state{cfg = #conn_cfg{max_datagram_frame_size_local = 0}} = State
) ->
    send_protocol_violation(<<"unexpected DATAGRAM frame">>, State);
%% A DATAGRAM larger than we advertised is refused as it is decoded.
process_frame(app, {datagram, Data}, State) ->
    deliver_datagram(Data, State);
process_frame(app, {datagram_with_length, Data}, State) ->
    deliver_datagram(Data, State);
%% NEW_TOKEN (RFC 9000 §8.1.3): servers MUST treat receipt as
%% PROTOCOL_VIOLATION. Clients accept and currently discard; caching
%% the token for reconnect-without-retry reuse depends on server-side
%% token issuance + validation, which aren't implemented yet and are
%% tracked as a follow-up.
process_frame(app, {new_token, _}, #state{cfg = #conn_cfg{role = server}} = State) ->
    close_with_error(
        app,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        0,
        <<"NEW_TOKEN received by server">>,
        State
    );
process_frame(app, {new_token, <<>>}, State) ->
    %% RFC 9000 Section 19.7
    close_with_error(
        app, transport, ?QUIC_FRAME_ENCODING_ERROR, 0, <<"empty NEW_TOKEN">>, State
    );
process_frame(
    app, {new_token, Token}, #state{remote_addr = Addr, cfg = #conn_cfg{role = client}} = State
) ->
    ok = quic_token_cache:put(Addr, Token),
    State;
process_frame(_Level, _Frame, State) ->
    %% Ignore unknown frames
    State.

%% draft-ietf-quic-ack-frequency-14 Section 4: a frame whose Sequence
%% Number is not above the largest processed is ignored, fields and all.
apply_ack_frequency(
    Seq,
    _Threshold,
    _Delay,
    _Reordering,
    #state{
        peer_ack_freq = #peer_ack_freq{seq = Last}
    } = State
) when Seq =< Last ->
    State;
%% Section 4: a Requested Max Ack Delay below our min_ack_delay or at
%% 2^14 ms or more is a PROTOCOL_VIOLATION.
apply_ack_frequency(_Seq, _Threshold, Delay, _Reordering, State) when
    Delay < ?MIN_ACK_DELAY_US orelse Delay >= ?MAX_REQUESTED_ACK_DELAY_US
->
    close_with_error(
        app,
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        ?FRAME_ACK_FREQUENCY,
        <<"invalid Requested Max Ack Delay">>,
        State
    );
apply_ack_frequency(Seq, Threshold, DelayUs, Reordering, #state{ack_timer = Timer} = State) ->
    DelayMs = DelayUs div 1000,
    %% A timer armed for a longer delay is dropped; this ack-eliciting packet arms a new one.
    NewTimer =
        case (DelayMs < ack_delay_ms(State)) of
            true ->
                cancel_timer(Timer),
                undefined;
            false ->
                Timer
        end,
    State#state{
        ack_timer = NewTimer,
        peer_ack_freq = #peer_ack_freq{
            seq = Seq,
            tolerance = min(Threshold, ?MAX_ACK_ELICITING_THRESHOLD) + 1,
            max_ack_delay = DelayMs,
            reordering = Reordering,
            largest_acked = largest_acked_sent(State#state.peer_ack_freq)
        }
    }.

largest_acked_sent(undefined) -> -1;
largest_acked_sent(#peer_ack_freq{largest_acked = L}) -> L.

%% Ask the peer for the ACK frequency the congestion controller wants, once
%% it advertised min_ack_delay (draft-ietf-quic-ack-frequency-14 Section 4).
maybe_request_ack_frequency(#state{cc_state = CC, loss_state = LossState} = State) ->
    SrttUs = quic_rtt:smoothed(quic_loss:rtt(LossState)) * 1000,
    case quic_cc:ack_frequency(CC, SrttUs) of
        none -> State;
        Request -> request_ack_frequency(Request, State)
    end.

request_ack_frequency({Threshold, Delay0, Reordering0}, #state{transport_params = TP} = State) ->
    case maps:get(min_ack_delay, TP, undefined) of
        undefined ->
            State;
        PeerMin ->
            %% Section 4: no less than the peer's min_ack_delay, below 2^14 ms.
            Delay = min(max(Delay0, PeerMin), ?MAX_REQUESTED_ACK_DELAY_US - 1),
            Request = {Threshold, Delay, reordering_threshold(Reordering0, State)},
            Now = erlang:monotonic_time(millisecond),
            case ack_frequency_due(Request, Now, State) of
                true -> send_ack_frequency(Request, Now, State);
                false -> State
            end
    end.

%% Section 9: a Reordering Threshold above 1 follows loss detection's
%% packet threshold, which grows with the reordering seen.
reordering_threshold(Reordering, #state{loss_state = LossState}) when Reordering > 1 ->
    max(Reordering, quic_loss:reorder_threshold(app, LossState));
reordering_threshold(Reordering, _State) ->
    Reordering.

%% A change asking for ACKs as often or more goes out at once; one asking
%% for fewer at most once per smoothed RTT (Section 8.1).
ack_frequency_due({T, D, R} = Request, Now, State) ->
    {CT, CD, CR, SentAt} = current_ack_frequency(State),
    case Request of
        {CT, CD, CR} ->
            false;
        _ when T =< CT, D =< CD, R =< CR ->
            true;
        _ when SentAt =:= undefined ->
            true;
        _ ->
            Now - SentAt >= quic_rtt:smoothed(quic_loss:rtt(State#state.loss_state))
    end.

%% What the peer does now: RFC 9000 Section 13.2 until we asked otherwise.
current_ack_frequency(#state{ack_freq_req = undefined, transport_params = TP}) ->
    {1, maps:get(max_ack_delay, TP, ?DEFAULT_MAX_ACK_DELAY) * 1000, 1, undefined};
current_ack_frequency(#state{ack_freq_req = Req}) ->
    #ack_freq_req{threshold = T, max_ack_delay = D, reordering = R, sent_at = SentAt} = Req,
    {T, D, R, SentAt}.

send_ack_frequency({Threshold, Delay, Reordering} = Request, Now, State0) ->
    Seq =
        case State0#state.ack_freq_req of
            undefined -> 0;
            #ack_freq_req{seq = Last} -> Last + 1
        end,
    %% Sent like the other control frames; their cwnd check is reviewed separately.
    State = send_frame({ack_frequency, Seq, Threshold, Delay, Reordering}, State0),
    #state{loss_state = LossState, cc_state = CC} = State,
    %% Section 7: the PTO uses the larger max_ack_delay until the peer has the request.
    DelayMs = (Delay + 999) div 1000,
    {LossState1, Pending} =
        case (DelayMs >= quic_loss:max_ack_delay(LossState)) of
            true -> {quic_loss:set_max_ack_delay(LossState, DelayMs), undefined};
            false -> {LossState, DelayMs}
        end,
    State#state{
        loss_state = LossState1,
        cc_state = quic_cc:on_ack_frequency(CC, Request),
        ack_freq_req = #ack_freq_req{
            seq = Seq,
            threshold = Threshold,
            max_ack_delay = Delay,
            reordering = Reordering,
            sent_at = Now,
            pending_pto_delay = Pending
        }
    }.

%% Section 7: a lower max_ack_delay counts once its request is acknowledged.
ack_frequency_acked(
    Acked,
    LateAcked,
    #state{
        ack_freq_req = #ack_freq_req{seq = Seq, pending_pto_delay = DelayMs} = Req,
        loss_state = LossState
    } = State
) when DelayMs =/= undefined ->
    case
        lists:any(
            fun(Frames) ->
                lists:any(
                    fun
                        ({ack_frequency, S, _, _, _}) -> S =:= Seq;
                        (_) -> false
                    end,
                    Frames
                )
            end,
            LateAcked ++ [Frames || #sent_packet{frames = Frames} <- Acked]
        )
    of
        true ->
            State#state{
                loss_state = quic_loss:set_max_ack_delay(LossState, DelayMs),
                ack_freq_req = Req#ack_freq_req{pending_pto_delay = undefined}
            };
        false ->
            State
    end;
ack_frequency_acked(_Acked, _LateAcked, State) ->
    State.

%% draft-ietf-quic-ack-frequency-14 Section 5: the controller may want the
%% packet that ends a flight, cwnd full or nothing left queued, to carry
%% IMMEDIATE_ACK.
flight_end_immediate_ack(Bytes, More, CC, State) ->
    quic_cc:immediate_ack(CC) andalso peer_takes_ack_frequency(State) andalso
        ((quic_cc:available_cwnd(CC) < Bytes + quic_cc:max_datagram_size(CC)) orelse
            (not More andalso (State#state.send_queue_count =:= 0))).

%% The packet with IMMEDIATE_ACK added still fits the current MTU.
immediate_ack_fits(Payload, #state{dcid = Dcid, pn_app = #pn_space{next_pn = PN}} = State) ->
    Size =
        1 + byte_size(Dcid) + send_pn_length(app, PN, State) + erlang:iolist_size(Payload) + 1 + 16,
    Size =< get_current_mtu(State).

%% Section 7: a PTO probe can carry IMMEDIATE_ACK, so its ACK is not
%% held back by the peer's ACK delay.
probe_immediate_ack(#state{hs = #hs{hs_probe = true}} = State) ->
    peer_takes_ack_frequency(State);
probe_immediate_ack(_State) ->
    false.

%% The peer advertised min_ack_delay (Section 3).
peer_takes_ack_frequency(#state{transport_params = TP}) ->
    maps:is_key(min_ack_delay, TP).

%% What an ACK means beyond loss and congestion accounting. Only the
%% application space has streams, PMTU probes and a send queue, so the
%% handshake spaces take the short path: replay what was lost, at their
%% own encryption level.
app_ack_tail(AckedPackets, LostPackets0, LateAcked, Spurious, State0) ->
    {LostPackets, State1} = drop_late_acked(app, LateAcked, LostPackets0, State0),
    %% Handle PMTU probe ACKs. Only walk the acked list when a
    %% probe is actually outstanding - the common bulk-ACK case
    %% has none and skips the per-packet fold.
    State2 =
        case pmtu_probe_outstanding(State1) of
            true ->
                lists:foldl(
                    fun(#sent_packet{pn = PN}, S) ->
                        handle_pmtu_probe_ack(PN, S)
                    end,
                    State1,
                    AckedPackets
                );
            false ->
                State1
        end,

    %% Black hole detection: one strike per loss event, and
    %% any large packet acked in this ACK clears the strikes.
    State2a = handle_pmtu_ack_event(AckedPackets, State2),
    State2b = handle_pmtu_loss_event(LostPackets, State2a),

    %% Handle PMTU probe losses while searching
    State3 = lists:foldl(
        fun(#sent_packet{pn = PN, size = Size}, S) ->
            handle_pmtu_probe_loss(PN, Size, S)
        end,
        State2b,
        LostPackets
    ),

    %% Retransmit lost packets
    State4 = retransmit_lost_packets(LostPackets, State3),

    %% Close the send side of streams whose FIN the peer just
    %% acked (RFC 9000 §3.1 "Data Recvd"). Reclaiming here, and
    %% not at send time, paces MAX_STREAMS credit to what the
    %% peer has actually consumed; granting at send time let a
    %% peer run far ahead of its own completions. Late ACKs count too
    %% (RFC 9000 Section 13.3).
    State4a =
        case
            lists:usort(
                [
                    Sid
                 || #sent_packet{frames = Fs} <- AckedPackets,
                    {stream, Sid, _O, _D, true} <- Fs
                ] ++ [Sid || Fs <- LateAcked, {stream, Sid, _, _, true} <- Fs]
            )
        of
            [] -> State4;
            FinSids -> lists:foldl(fun settle_fin_ack/2, State4, FinSids)
        end,

    State4c = prune_retired_peer_cids(AckedPackets, LateAcked, State4a),
    %% Ask the peer for the ACK frequency the controller wants now.
    State4b = maybe_request_ack_frequency(ack_frequency_acked(AckedPackets, LateAcked, State4c)),

    %% cwnd may have reopened: held handshake packets, then held control
    %% frames, then the send queue, retransmit_stream entries included.
    News =
        AckedPackets =/= [] orelse LostPackets =/= [] orelse LateAcked =/= [] orelse Spurious,
    State7 = send_held_after_ack(News, drain_pending_hs(State4b)),
    %% Finish the parked streams this ACK carried data of.
    State8 = complete_parked(AckedPackets, LateAcked, State7),
    %% The PTO is re-armed once per receive pass, not once per ACK frame:
    %% inside a pass flush_event/2 runs at its end.
    case State8 of
        #state{recv_pass = true, pto_dirty = true} -> State8;
        #state{recv_pass = true} -> State8#state{pto_dirty = true};
        _ -> flush_event(State8, rearm)
    end.

%% An ACK frame that acknowledged nothing new and undid no window cut made
%% no room for the held control frames.
send_held_after_ack(false, #state{ctrl_queue = {Held, _}} = State) when Held > 0 ->
    State;
send_held_after_ack(_News, State) ->
    send_held(State).

handshake_ack_tail(Level, LostPackets0, LateAcked, State0) ->
    {LostPackets, State1} = drop_late_acked(Level, LateAcked, LostPackets0, State0),
    State2 = retransmit_lost_handshake(Level, LostPackets, State1),
    State3 = send_held(drain_pending_hs(note_handshake_ack(Level, State2))),
    flush_event(State3#state{pto_dirty = true}, event).

%% A Handshake acknowledgement tells a client the server has processed a
%% protected packet from it, so its address is validated.
note_handshake_ack(handshake, #state{cfg = #conn_cfg{role = client}} = State) ->
    State#state{hs = (State#state.hs)#hs{handshake_ack_received = true}};
note_handshake_ack(_Level, State) ->
    State.

%% A lost CRYPTO frame goes back out at the level it was sent from.
%% Routing it through the application send path would encrypt it with
%% keys the peer cannot use yet.
retransmit_lost_handshake(_Level, [], State) ->
    State;
retransmit_lost_handshake(Level, LostPackets, State) ->
    Resend =
        case peer_undecided(State) of
            true -> fun(Frame, S) -> enqueue_hs(Level, quic_frame:encode(Frame), [Frame], S) end;
            false -> fun(Frame, S) -> send_at_level(Level, Frame, S) end
        end,
    lists:foldl(
        fun(#sent_packet{frames = Frames}, Acc) ->
            lists:foldl(
                fun
                    ({crypto, _Off, _Data} = Frame, Acc1) ->
                        Resend(Frame, Acc1);
                    (_Other, Acc1) ->
                        Acc1
                end,
                Acc,
                Frames
            )
        end,
        State,
        LostPackets
    ).

send_at_level(Space, Frame, State) ->
    send_at_level(Space, quic_frame:encode(Frame), [Frame], State).

send_at_level(initial, Payload, Frames, State) ->
    send_initial_packet(Payload, Frames, State);
send_at_level(handshake, Payload, Frames, State) ->
    send_handshake_packet(Payload, Frames, State).

%% Helper to remove a stream from the send queue (tuple of 8 queues)
%% Returns {NewPQ, RemovedBytes, RemovedCount} to allow adjusting the
%% send_queue_bytes (for memory cap) and send_queue_count (for O(1)
%% emptiness check) counters.
remove_stream_from_queue(StreamId, PQ) ->
    %% Filter out entries for this stream from all 8 priority buckets
    %% Entries are 6-tuples: {retransmit_stream, StreamId, Offset, Data, Fin, DataSize}
    {NewQueues, RemovedBytes, RemovedCount} =
        lists:foldl(
            fun(I, {Queues, Bytes, Count}) ->
                Q = element(I, PQ),
                %% Calculate bytes + entry count to remove before filtering.
                {BytesToRemove, CountToRemove} = queue:fold(
                    fun
                        ({_, SId, _, _, _, DataSize}, {BAcc, CAcc}) when SId =:= StreamId ->
                            {BAcc + DataSize, CAcc + 1};
                        (_, Acc) ->
                            Acc
                    end,
                    {0, 0},
                    Q
                ),
                %% Filter to keep only other streams
                Kept = queue:filter(fun({_, SId, _, _, _, _}) -> SId =/= StreamId end, Q),
                {[Kept | Queues], Bytes + BytesToRemove, Count + CountToRemove}
            end,
            {[], 0, 0},
            lists:seq(1, 8)
        ),
    {list_to_tuple(lists:reverse(NewQueues)), RemovedBytes, RemovedCount}.

%% Buffer CRYPTO data and process when complete messages are available
buffer_crypto_data(Level, Offset, Data, State) ->
    LevelAtom =
        case Level of
            initial -> initial;
            handshake -> handshake;
            app -> app;
            _ -> initial
        end,

    %% Get current buffer
    Buffer = maps:get(LevelAtom, (State#state.hs)#hs.crypto_buffer, gb_trees:empty()),

    %% Bound out-of-order CRYPTO reassembly so a peer cannot grow memory
    %% before the handshake completes (RFC 9000 §7.5). Offsets beyond the
    %% cap can never become contiguous, so reject them too.
    BufferedBytes = maps:get(LevelAtom, (State#state.hs)#hs.crypto_buffered, 0),
    Overflow =
        (Offset > ?MAX_CRYPTO_BUFFER_BYTES) orelse
            ((BufferedBytes + byte_size(Data)) > ?MAX_CRYPTO_BUFFER_BYTES) orelse
            (gb_trees:size(Buffer) >= ?MAX_CRYPTO_BUFFER_ENTRIES),
    case Overflow of
        true ->
            ?LOG_DEBUG(
                #{
                    what => crypto_buffer_exceeded,
                    level => LevelAtom,
                    buffered_bytes => BufferedBytes,
                    entries => gb_trees:size(Buffer)
                },
                ?QUIC_LOG_META
            ),
            close_with_transport_error(
                ?QUIC_CRYPTO_BUFFER_EXCEEDED, <<"crypto buffer exceeded">>, State
            );
        false ->
            %% A handshake-level CRYPTO duplicate from offset 0 at a
            %% client that has sent its Finished means the server's
            %% retransmission timer fired: the Finished was lost, and
            %% nothing else retransmits it once the statem has left
            %% `handshaking'. Resend it (CRYPTO offsets are idempotent).
            Expected = maps:get(LevelAtom, (State#state.hs)#hs.crypto_offset, 0),
            State0 =
                case
                    LevelAtom =:= handshake andalso
                        (State#state.cfg)#conn_cfg.role =:= client andalso
                        (State#state.hs)#hs.client_hs_flight =/= undefined andalso
                        Offset =:= 0 andalso Expected > 0
                of
                    true ->
                        send_handshake_crypto((State#state.hs)#hs.client_hs_flight, State);
                    false ->
                        State
                end,
            %% Add data to buffer, keeping the longer chunk if the peer
            %% already sent one at this offset.
            {NewBuffer, Added} = quic_reassembly:keep_longest_chunk(Offset, Data, Buffer),
            State1 = store_crypto_buffer(LevelAtom, NewBuffer, Added, State0),

            %% Try to process contiguous data
            process_crypto_buffer(LevelAtom, State1)
    end.

%% Process contiguous CRYPTO data
process_crypto_buffer(Level, State) ->
    Buffer = maps:get(Level, (State#state.hs)#hs.crypto_buffer, gb_trees:empty()),
    ExpectedOffset = maps:get(Level, (State#state.hs)#hs.crypto_offset, 0),

    case gb_trees:lookup(ExpectedOffset, Buffer) of
        {value, Data} ->
            %% Process this data
            State1 = process_tls_data(Level, Data, State),

            %% Update offset and remove from buffer
            NewOffset = ExpectedOffset + byte_size(Data),
            NewBuffer = gb_trees:delete(ExpectedOffset, Buffer),
            State2 = store_crypto_buffer(Level, NewBuffer, -byte_size(Data), State1#state{
                hs = (State1#state.hs)#hs{
                    crypto_offset = maps:put(Level, NewOffset, (State1#state.hs)#hs.crypto_offset)
                }
            }),

            case crypto_level_closed(Level, State2) of
                true -> reject_unconsumed_crypto(Level, NewOffset, State2);
                false -> process_crypto_buffer(Level, State2)
            end;
        none ->
            %% Nothing keyed exactly at ExpectedOffset, which does not mean a
            %% gap: a peer may re-frame CRYPTO data it retransmits (RFC 9000
            %% §13.3), so the bytes we need can sit inside a chunk that starts
            %% earlier. Drop what is already consumed, re-key what straddles
            %% the offset, then retry once. Storing the trimmed buffer also
            %% stops duplicate retransmissions from accumulating against
            %% ?MAX_CRYPTO_BUFFER_BYTES and closing a healthy connection.
            {Trimmed, Removed} = quic_reassembly:trim_reassembly_buffer(Buffer, ExpectedOffset),
            State1 = store_crypto_buffer(Level, Trimmed, -Removed, State),
            case gb_trees:is_defined(ExpectedOffset, Trimmed) of
                true -> process_crypto_buffer(Level, State1);
                false -> State1
            end
    end.

store_crypto_buffer(Level, Buffer, Delta, #state{hs = HS} = State) ->
    #hs{crypto_buffer = Buffers, crypto_buffered = Buffered} = HS,
    State#state{
        hs = HS#hs{
            crypto_buffer = maps:put(Level, Buffer, Buffers),
            crypto_buffered = maps:update_with(Level, fun(B) -> B + Delta end, Delta, Buffered)
        }
    }.

reject_unconsumed_crypto(Level, Offset, State) ->
    Buffer = maps:get(Level, (State#state.hs)#hs.crypto_buffer),
    case gb_trees:is_empty(element(1, quic_reassembly:trim_reassembly_buffer(Buffer, Offset))) of
        true ->
            State;
        false ->
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION,
                <<"unconsumed CRYPTO data at a previous encryption level">>,
                State
            )
    end.

%% TLS has moved past this level for receiving (RFC 9001 Section 4.1.3).
crypto_level_closed(initial, #state{hs = #hs{tls_state = T}}) ->
    T =/= undefined andalso T =/= ?TLS_AWAITING_CLIENT_HELLO andalso
        T =/= ?TLS_AWAITING_SERVER_HELLO;
crypto_level_closed(handshake, #state{hs = #hs{tls_state = T}}) ->
    T =:= ?TLS_HANDSHAKE_COMPLETE;
crypto_level_closed(_Level, _State) ->
    false.

%% Key logging is opt-in via SSLKEYLOGFILE and off otherwise; see
%% quic_keylog for why it exists and what it exposes.
keylog_handshake(ClientRandom, ClientSecret, ServerSecret) ->
    quic_keylog:log(client_handshake, ClientRandom, ClientSecret),
    quic_keylog:log(server_handshake, ClientRandom, ServerSecret).

keylog_application(ClientRandom, ClientSecret, ServerSecret) ->
    quic_keylog:log(client_application, ClientRandom, ClientSecret),
    quic_keylog:log(server_application, ClientRandom, ServerSecret).

%%====================================================================
%% TLS message driver
%%
%% The second half of the handshake, reached from packet processing
%% rather than from the TLS section above: CRYPTO frames arrive here,
%% are reassembled, and drive the TLS state machine.
%%====================================================================

%% Process TLS handshake data from CRYPTO frames
process_tls_data(Level, Data, State) ->
    %% Prepend any buffered incomplete TLS data
    BufferedData = maps:get(Level, (State#state.hs)#hs.tls_buffer, <<>>),
    FullData = <<BufferedData/binary, Data/binary>>,
    %% Clear the buffer before processing
    State1 = State#state{
        hs = (State#state.hs)#hs{tls_buffer = maps:put(Level, <<>>, (State#state.hs)#hs.tls_buffer)}
    },
    process_tls_messages(Level, FullData, State1).

%% Process TLS messages
process_tls_messages(_Level, <<>>, State) ->
    State;
process_tls_messages(Level, Data, State) ->
    case quic_tls:decode_handshake_message(Data) of
        {ok, {Type, Body}, Rest} ->
            case tls_message_level(Type) of
                Level ->
                    %% Capture the ORIGINAL bytes from the wire (including TLS header)
                    OriginalMsg = binary:part(Data, 0, 4 + byte_size(Body)),
                    %% Pass the original bytes to process_tls_message for transcript
                    State1 = process_tls_message(Level, Type, Body, OriginalMsg, State),
                    case Rest =/= <<>> andalso crypto_level_closed(Level, State1) of
                        _ when State1#state.closing_frame =/= undefined ->
                            %% RFC 9846 Section 6.2: a fatal alert ends the
                            %% handshake; the rest of the flight is not read.
                            State1;
                        true ->
                            close_with_transport_error(
                                ?QUIC_PROTOCOL_VIOLATION,
                                <<"unconsumed CRYPTO data at a previous encryption level">>,
                                State1
                            );
                        false ->
                            process_tls_messages(Level, Rest, State1)
                    end;
                _ when
                    Type =:= ?TLS_CERTIFICATE_REQUEST,
                    Level =:= app,
                    (State#state.cfg)#conn_cfg.role =:= client
                ->
                    %% RFC 9001 Section 4.4: a client treats a post-handshake
                    %% CertificateRequest as a PROTOCOL_VIOLATION.
                    close_with_transport_error(
                        ?QUIC_PROTOCOL_VIOLATION,
                        <<"post-handshake CertificateRequest">>,
                        State
                    );
                _ ->
                    send_tls_alert(
                        ?TLS_ALERT_UNEXPECTED_MESSAGE,
                        <<"handshake message at the wrong encryption level">>,
                        State
                    )
            end;
        {error, incomplete} ->
            %% Buffer the incomplete data for next CRYPTO frame
            State#state{
                hs = (State#state.hs)#hs{
                    tls_buffer = maps:put(Level, Data, (State#state.hs)#hs.tls_buffer)
                }
            };
        {error, _Err} ->
            State
    end.

%% The encryption level each handshake message travels at (RFC 9001
%% Section 4.1.3, Figure 5). QUIC replaces KeyUpdate (RFC 9001 Section 6)
%% and has no EndOfEarlyData (Section 8.3), and post-handshake client
%% authentication is not used (Section 4.4).
tls_message_level(?TLS_CLIENT_HELLO) -> initial;
tls_message_level(?TLS_SERVER_HELLO) -> initial;
tls_message_level(?TLS_ENCRYPTED_EXTENSIONS) -> handshake;
tls_message_level(?TLS_CERTIFICATE_REQUEST) -> handshake;
tls_message_level(?TLS_CERTIFICATE) -> handshake;
tls_message_level(?TLS_CERTIFICATE_VERIFY) -> handshake;
tls_message_level(?TLS_FINISHED) -> handshake;
tls_message_level(?TLS_NEW_SESSION_TICKET) -> app;
tls_message_level(_Type) -> none.

%% Process individual TLS messages
%% OriginalMsg contains the exact bytes from the wire for transcript computation

%% Server receives ClientHello
process_tls_message(
    _Level,
    ?TLS_CLIENT_HELLO,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = server}, hs = #hs{tls_state = ?TLS_AWAITING_CLIENT_HELLO}} =
        StateChIn
) ->
    case quic_tls:parse_client_hello(Body) of
        {ok, #{session_id := SessionId}} when SessionId =/= <<>> ->
            %% RFC 9001 Section 8.4: no middlebox compatibility mode.
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION, <<"non-empty legacy_session_id">>, StateChIn
            );
        {ok,
            #{
                random := _ClientRandom,
                key_share := KeyShareEntries,
                cipher_suites := CipherSuites,
                session_id := SessionId
            } = ClientHelloInfo} ->
            %% RFC 9368 compatible version negotiation must be settled on
            %% the FIRST ClientHello, before any response goes out: a
            %% HelloRetryRequest sent in the old version followed by a
            %% ServerHello in the new one leaves the client mid-handshake
            %% with packets it cannot make sense of.
            State = maybe_negotiate_compatible_version(
                maps:get(transport_params, ClientHelloInfo, #{}),
                maps:get(early_data, ClientHelloInfo, false),
                StateChIn
            ),
            %% Server's order, steered to SHA-256 by a known external PSK.
            #conn_cfg{cipher_preference = CipherPref, psk_config = PskConfig} = State#state.cfg,
            KnownPsk = offered_external_psk(ClientHelloInfo, PskConfig, State),
            Cipher = quic_tls_negotiation:select_cipher(
                CipherSuites, CipherPref, external_psk_hash(KnownPsk)
            ),
            %% RFC 9846 §4.2.4 group negotiation: use the client's
            %% key_share directly when possible, otherwise send a
            %% HelloRetryRequest for a mutually-supported group.
            %% do_server_client_hello/6 carries the full PSK/0-RTT path
            %% (external PSK, resumption binder verification, single-use
            %% ticket consumption) once the group is settled.
            SupportedGroups = maps:get(supported_groups, ClientHelloInfo, []),
            case
                {Cipher,
                    quic_tls_negotiation:select_key_share_group(
                        (State#state.cfg)#conn_cfg.tls_groups, KeyShareEntries, SupportedGroups
                    )}
            of
                {none, _} ->
                    send_tls_alert(
                        ?TLS_ALERT_HANDSHAKE_FAILURE, <<"no common cipher suite">>, State
                    );
                {_, {direct, SelGroup}} ->
                    ClientPubKey = quic_tls_negotiation:extract_group_key(
                        SelGroup, KeyShareEntries
                    ),
                    do_server_client_hello(
                        SelGroup,
                        ClientPubKey,
                        Cipher,
                        KnownPsk,
                        ClientHelloInfo,
                        OriginalMsg,
                        State
                    );
                {_, {hrr, HrrGroup}} when not (State#state.hs)#hs.hrr_sent ->
                    send_hello_retry_request(HrrGroup, Cipher, SessionId, OriginalMsg, State);
                {_, {hrr, _}} ->
                    %% Client ignored our HRR group selection.
                    send_tls_alert(
                        ?TLS_ALERT_ILLEGAL_PARAMETER, <<"bad retry key_share">>, State
                    );
                {_, none} ->
                    send_tls_alert(?TLS_ALERT_HANDSHAKE_FAILURE, <<"no common group">>, State)
            end;
        {error, Reason} ->
            refuse_message(Reason, StateChIn)
    end;
%% Client receives ServerHello
process_tls_message(
    _Level,
    ?TLS_SERVER_HELLO,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{tls_state = ?TLS_AWAITING_SERVER_HELLO}} = State
) ->
    case quic_tls:parse_server_hello(Body) of
        {_, #{session_id := Echo}} when Echo =/= <<>> ->
            %% Our legacy_session_id is empty (RFC 9846 Section 4.2.3).
            notify_owner({error, {tls_alert, illegal_parameter}}, State),
            send_tls_alert(?TLS_ALERT_ILLEGAL_PARAMETER, State);
        {hrr, HrrInfo} ->
            handle_hello_retry_request(HrrInfo, OriginalMsg, State);
        {ok, #{cipher := Cipher} = ServerHelloMap} ->
            %% RFC 9846 §4.2.3: the selected suite must be one we offered.
            case lists:member(Cipher, (State#state.cfg)#conn_cfg.cipher_preference) of
                false ->
                    notify_owner({error, {tls_alert, illegal_parameter}}, State),
                    alert_and_exit(?TLS_ALERT_ILLEGAL_PARAMETER, State, illegal_parameter);
                true ->
                    ok
            end,
            case server_hello_suite_fits(Cipher, ServerHelloMap, State#state.hs) of
                false ->
                    notify_owner({error, {tls_alert, illegal_parameter}}, State),
                    alert_and_exit(?TLS_ALERT_ILLEGAL_PARAMETER, State, illegal_parameter);
                true ->
                    ok
            end,
            %% Determine handshake type: PSK (with or without DHE) vs
            %% standard cert-auth. PSK selection is signalled by the
            %% `selected_psk_identity' extension echoed in ServerHello.
            ServerPubKey = maps:get(public_key, ServerHelloMap),
            ServerGroup = maps:get(selected_group, ServerHelloMap),
            SelectedPskIdx = maps:get(selected_psk_identity, ServerHelloMap, undefined),
            PskMode =
                case ServerPubKey of
                    undefined -> psk_ke;
                    _ -> psk_dhe_ke
                end,
            case validate_client_psk_selection(SelectedPskIdx, PskMode, State) of
                {error, illegal_parameter} ->
                    notify_owner({error, {tls_alert, illegal_parameter}}, State),
                    send_tls_alert(?TLS_ALERT_ILLEGAL_PARAMETER, State);
                {error, Reason} ->
                    ?LOG_DEBUG(
                        #{what => psk_not_selected, reason => Reason},
                        ?QUIC_LOG_META
                    ),
                    notify_owner({error, psk_not_selected}, State),
                    State;
                {ok, ClientSelectedPsk} ->
                    %% psk_ke = ServerHello omits key_share; ECDHE is skipped.
                    SharedSecret =
                        case {ServerPubKey, ServerGroup} of
                            {undefined, undefined} ->
                                <<>>;
                            {_, Group} when Group =:= (State#state.hs)#hs.tls_group ->
                                quic_crypto:compute_shared_secret(
                                    (State#state.hs)#hs.tls_group,
                                    (State#state.hs)#hs.tls_private_key,
                                    ServerPubKey
                                );
                            _ ->
                                {error, illegal_parameter}
                        end,
                    %% A key_share that doesn't fit the negotiated group
                    %% (wrong length, or a group we didn't pick).
                    case SharedSecret of
                        {error, illegal_parameter} ->
                            notify_owner({error, {tls_alert, illegal_parameter}}, State),
                            alert_and_exit(?TLS_ALERT_ILLEGAL_PARAMETER, State, illegal_parameter);
                        {error, internal_error} ->
                            notify_owner({error, {tls_alert, internal_error}}, State),
                            alert_and_exit(?TLS_ALERT_INTERNAL_ERROR, State, internal_error);
                        _ ->
                            ok
                    end,

                    Transcript = <<
                        ((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary
                    >>,
                    TranscriptHash = quic_crypto:transcript_hash(Cipher, Transcript),

                    %% Cipher-aware hash length for the zero-PSK case.
                    HashLen =
                        case Cipher of
                            aes_256_gcm -> 48;
                            _ -> 32
                        end,
                    EarlySecret =
                        case ClientSelectedPsk of
                            #{secret := Secret} ->
                                quic_crypto:derive_early_secret(Cipher, Secret);
                            undefined ->
                                quic_crypto:derive_early_secret(Cipher, <<0:HashLen/unit:8>>)
                        end,

                    %% psk_ke uses zero IKM in place of the DHE shared secret.
                    HandshakeSecret =
                        case ClientSelectedPsk of
                            #{mode := psk_ke} ->
                                quic_crypto:derive_handshake_secret_psk_only(Cipher, EarlySecret);
                            _ ->
                                quic_crypto:derive_handshake_secret(
                                    Cipher, EarlySecret, SharedSecret
                                )
                        end,

                    ClientHsSecret = quic_crypto:derive_client_handshake_secret(
                        Cipher, HandshakeSecret, TranscriptHash
                    ),
                    ServerHsSecret = quic_crypto:derive_server_handshake_secret(
                        Cipher, HandshakeSecret, TranscriptHash
                    ),
                    keylog_handshake(
                        (State#state.hs)#hs.tls_ch1_random, ClientHsSecret, ServerHsSecret
                    ),
                    {ClientKey, ClientIV, ClientHP} =
                        quic_keys:derive_keys(ClientHsSecret, Cipher, State#state.version),
                    {ServerKey, ServerIV, ServerHP} =
                        quic_keys:derive_keys(ServerHsSecret, Cipher, State#state.version),
                    ClientHsKeys = #crypto_keys{
                        key = ClientKey, iv = ClientIV, hp = ClientHP, cipher = Cipher
                    },
                    ServerHsKeys = #crypto_keys{
                        key = ServerKey, iv = ServerIV, hp = ServerHP, cipher = Cipher
                    },

                    State1 = State#state{
                        hs = (State#state.hs)#hs{
                            tls_state = ?TLS_AWAITING_ENCRYPTED_EXT,
                            tls_transcript = Transcript,
                            handshake_secret = HandshakeSecret,
                            client_hs_secret = ClientHsSecret,
                            server_hs_secret = ServerHsSecret,
                            handshake_keys = {ClientHsKeys, ServerHsKeys},
                            negotiated_group = (State#state.hs)#hs.tls_group,
                            selected_psk = ClientSelectedPsk,
                            authenticated_until = psk_authenticated_until(ClientSelectedPsk)
                        }
                    },
                    send_initial_ack(State1)
            end;
        {error, Reason} ->
            refuse_message(Reason, State)
    end;
process_tls_message(
    _Level,
    ?TLS_ENCRYPTED_EXTENSIONS,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{tls_state = ?TLS_AWAITING_ENCRYPTED_EXT}} =
        State
) ->
    %% Update transcript - USE ORIGINAL BYTES
    Transcript = <<((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary>>,

    %% Next state depends on auth path: PSK-authenticated handshakes
    %% skip Certificate/CertificateVerify (RFC 9846 §4.5.1) and go
    %% straight to Finished.
    NextState =
        case (State#state.hs)#hs.selected_psk of
            undefined -> ?TLS_AWAITING_CERT;
            _ -> ?TLS_AWAITING_FINISHED
        end,

    case quic_tls:parse_encrypted_extensions(Body) of
        {ok, #{alpn := Alpn, early_data := EarlyDataInEE} = EE} ->
            TP = peer_transport_params(EE),
            ok = check_negotiated_alpn(Alpn, State),
            %% RFC 9001 §4.6.2: a client that offered 0-RTT (i.e. has
            %% derived early_keys from a session ticket) confirms
            %% acceptance by the presence of the empty `early_data'
            %% extension in EncryptedExtensions. Absence is rejection.
            %% Clients that did not offer 0-RTT keep the default `false'.
            OfferedZeroRtt = (State#state.hs)#hs.early_keys =/= undefined,
            EarlyDataAccepted = OfferedZeroRtt andalso EarlyDataInEE,
            State0 = State#state{
                alpn = Alpn,
                hs = (State#state.hs)#hs{
                    tls_state = NextState,
                    tls_transcript = Transcript,
                    early_data_accepted = EarlyDataAccepted
                }
            },
            %% Apply peer transport params (extracts active_connection_id_limit).
            %% Client already has handshake keys at this point, so the CLOSE
            %% (if any) can be emitted immediately.
            %% The idle timeout now depends on the peer's max_idle_timeout.
            State1 = maybe_emit_pending_close(
                set_idle_timer(apply_peer_transport_params(TP, State0))
            ),
            %% Finalise 0-RTT bookkeeping: if the client offered 0-RTT and
            %% the server did NOT accept, reset every stream that carried
            %% 0-RTT data and notify the owner so the application protocol
            %% can re-issue the affected requests.
            finalize_zero_rtt_state(State1);
        {error, Reason} ->
            refuse_message(Reason, State)
    end;
%% Client receives server Certificate
process_tls_message(
    _Level,
    ?TLS_CERTIFICATE,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{tls_state = ?TLS_AWAITING_CERT}} = State
) ->
    Transcript = <<((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary>>,
    %% Parse and store peer certificate. The chain and identity are
    %% validated at CertificateVerify, where the signature also proves
    %% the server holds the leaf's private key.
    case quic_tls:parse_certificate(Body) of
        {ok, #{certificates := Certs}} ->
            server_certificate(Certs, Transcript, State);
        {error, Reason} ->
            refuse_message(Reason, State)
    end;
%% Client receives server CertificateVerify
process_tls_message(
    _Level,
    ?TLS_CERTIFICATE_VERIFY,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{tls_state = ?TLS_AWAITING_CERT_VERIFY}} = State
) ->
    case quic_tls:parse_certificate_verify(Body) of
        {ok, #{algorithm := Alg}} ->
            case cert_verify_scheme_offered(Alg, State) of
                true -> server_certificate_verify(Alg, Body, OriginalMsg, State);
                false -> unoffered_signature_scheme(Alg, State)
            end;
        {error, Reason} ->
            refuse_message(Reason, State)
    end;
%% Client receives server's Finished
process_tls_message(
    _Level,
    ?TLS_FINISHED,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{tls_state = ?TLS_AWAITING_FINISHED}} = State
) ->
    %% Get cipher from handshake keys for cipher-aware operations
    {ClientHsKeys, _} = (State#state.hs)#hs.handshake_keys,
    Cipher = ClientHsKeys#crypto_keys.cipher,

    %% Verify server Finished
    case finished_verify_data(Body, Cipher) of
        {ok, VerifyData} ->
            TranscriptHash = quic_crypto:transcript_hash(
                Cipher, (State#state.hs)#hs.tls_transcript
            ),
            case
                quic_tls:verify_finished(
                    VerifyData, (State#state.hs)#hs.server_hs_secret, TranscriptHash, Cipher
                )
            of
                true ->
                    %% Update transcript with server Finished - USE ORIGINAL BYTES
                    Transcript = <<
                        ((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary
                    >>,
                    TranscriptHashFinal = quic_crypto:transcript_hash(Cipher, Transcript),

                    %% Derive master secret and application keys (cipher-aware)
                    MasterSecret = quic_crypto:derive_master_secret(
                        Cipher, (State#state.hs)#hs.handshake_secret
                    ),
                    ClientAppSecret = quic_crypto:derive_client_app_secret(
                        Cipher, MasterSecret, TranscriptHashFinal
                    ),
                    ServerAppSecret = quic_crypto:derive_server_app_secret(
                        Cipher, MasterSecret, TranscriptHashFinal
                    ),
                    keylog_application(
                        (State#state.hs)#hs.tls_ch1_random, ClientAppSecret, ServerAppSecret
                    ),

                    %% Derive app keys
                    {ClientKey, ClientIV, ClientHP} = quic_keys:derive_keys(
                        ClientAppSecret, Cipher, State#state.version
                    ),
                    {ServerKey, ServerIV, ServerHP} = quic_keys:derive_keys(
                        ServerAppSecret, Cipher, State#state.version
                    ),

                    ClientAppKeys = quic_aead_ctx:with_ids(#crypto_keys{
                        key = ClientKey, iv = ClientIV, hp = ClientHP, cipher = Cipher
                    }),
                    ServerAppKeys = quic_aead_ctx:with_ids(#crypto_keys{
                        key = ServerKey, iv = ServerIV, hp = ServerHP, cipher = Cipher
                    }),

                    %% Initialize key update state with app secrets for future key updates
                    KeyState = #key_update_state{
                        current_phase = 0,
                        current_keys = {ClientAppKeys, ServerAppKeys},
                        prev_keys = undefined,
                        client_app_secret = ClientAppSecret,
                        server_app_secret = ServerAppSecret,
                        update_state = idle
                    },

                    %% If server requested client certificate (CertificateRequest received),
                    %% send Certificate and optionally CertificateVerify before Finished
                    %% RFC 9846 Section 4.5.1: client MUST send Certificate if server sent CertificateRequest
                    {CertPayload, Transcript2} =
                        case (State#state.hs)#hs.cert_request_received of
                            true ->
                                case (State#state.cfg)#conn_cfg.client_cert of
                                    undefined ->
                                        %% No client cert - send empty Certificate, no CertificateVerify
                                        EmptyCertMsg = quic_tls:build_certificate(<<>>, []),
                                        {EmptyCertMsg, <<Transcript/binary, EmptyCertMsg/binary>>};
                                    ClientCert ->
                                        %% Have client cert - send Certificate + CertificateVerify
                                        AllClientCerts = [
                                            ClientCert
                                            | (State#state.cfg)#conn_cfg.client_cert_chain
                                        ],
                                        ClientCertMsg = quic_tls:build_certificate(
                                            <<>>, AllClientCerts
                                        ),
                                        T1 = <<Transcript/binary, ClientCertMsg/binary>>,
                                        TranscriptHashCV = quic_crypto:transcript_hash(Cipher, T1),
                                        %% Pick a scheme the server offered and our
                                        %% key can produce; fall back to the key's
                                        %% natural scheme if the offer is empty.
                                        SigAlg = client_cert_verify_code(State),
                                        ClientCertVerifyMsg = quic_tls:build_certificate_verify_client(
                                            SigAlg,
                                            (State#state.cfg)#conn_cfg.client_private_key,
                                            TranscriptHashCV
                                        ),
                                        {
                                            <<ClientCertMsg/binary, ClientCertVerifyMsg/binary>>,
                                            <<T1/binary, ClientCertVerifyMsg/binary>>
                                        }
                                end;
                            false ->
                                %% No CertificateRequest - send nothing before Finished
                                {<<>>, Transcript}
                        end,

                    %% Compute client Finished using updated transcript
                    TranscriptHash2 = quic_crypto:transcript_hash(Cipher, Transcript2),
                    ClientFinishedKey = quic_crypto:derive_finished_key(
                        Cipher, (State#state.hs)#hs.client_hs_secret
                    ),
                    ClientVerifyData = quic_crypto:compute_finished_verify(
                        Cipher, ClientFinishedKey, TranscriptHash2
                    ),
                    ClientFinishedMsg = quic_tls:build_finished(ClientVerifyData),

                    %% Combine Certificate(+CertificateVerify) and Finished into one payload
                    HandshakePayload = <<CertPayload/binary, ClientFinishedMsg/binary>>,

                    State0 = count_early_data(State#state{
                        app_keys = {ClientAppKeys, ServerAppKeys},
                        key_state = KeyState,
                        hs = (State#state.hs)#hs{
                            tls_state = ?TLS_HANDSHAKE_COMPLETE,
                            client_hs_flight = HandshakePayload,
                            tls_transcript = <<Transcript2/binary, ClientFinishedMsg/binary>>,
                            master_secret = MasterSecret
                        }
                    }),
                    State1 = discard_early_keys(State0),

                    %% Send client Certificate(+CertificateVerify)+Finished,
                    %% segmented so no datagram exceeds max_udp_payload_size.
                    send_handshake_crypto(HandshakePayload, State1);
                false ->
                    send_tls_alert(?TLS_ALERT_DECRYPT_ERROR, State)
            end;
        {error, _} ->
            send_tls_alert(?TLS_ALERT_DECODE_ERROR, State)
    end;
%% Server receives client's Finished
process_tls_message(
    _Level,
    ?TLS_FINISHED,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = server}, hs = #hs{tls_state = ?TLS_AWAITING_CLIENT_FINISHED}} =
        State
) ->
    {ClientHsKeys, _} = (State#state.hs)#hs.handshake_keys,
    Cipher = ClientHsKeys#crypto_keys.cipher,

    case finished_verify_data(Body, Cipher) of
        {ok, VerifyData} ->
            %% Verify client's Finished using client handshake secret
            TranscriptHash = quic_crypto:transcript_hash(
                Cipher, (State#state.hs)#hs.tls_transcript
            ),
            case
                quic_tls:verify_finished(
                    VerifyData, (State#state.hs)#hs.client_hs_secret, TranscriptHash, Cipher
                )
            of
                true ->
                    %% Update transcript with client Finished
                    Transcript = <<
                        ((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary
                    >>,

                    %% Derive resumption_master_secret (RFC 9846 Section 7.1)
                    %% resumption_master_secret = Derive-Secret(master_secret, "res master",
                    %%                                          ClientHello..client Finished)
                    FinalTranscriptHash = quic_crypto:transcript_hash(Cipher, Transcript),
                    ResumptionSecret = quic_ticket:derive_resumption_secret(
                        Cipher, (State#state.hs)#hs.master_secret, FinalTranscriptHash, <<>>
                    ),

                    %% Application keys are already derived when server sent its Finished
                    State1 = State#state{
                        hs = (State#state.hs)#hs{
                            tls_state = ?TLS_HANDSHAKE_COMPLETE,
                            tls_transcript = Transcript,
                            resumption_secret = ResumptionSecret
                        }
                    },

                    %% The server's handshake is confirmed once complete
                    %% (RFC 9001 §4.1.2); tell the client.
                    State2 = send_handshake_done(confirm_handshake(State1)),

                    %% Send NewSessionTicket to enable session resumption
                    send_new_session_ticket(State2);
                false ->
                    send_tls_alert(?TLS_ALERT_DECRYPT_ERROR, State)
            end;
        {error, _} ->
            send_tls_alert(?TLS_ALERT_DECODE_ERROR, State)
    end;
%% Client receives NewSessionTicket from server (post-handshake)
%% RFC 9846 Section 4.7.1
process_tls_message(
    _Level,
    ?TLS_NEW_SESSION_TICKET,
    Body,
    _OriginalMsg,
    #state{
        alpn = ALPN,
        app_keys = {ClientAppKeys, _},
        cfg = #conn_cfg{
            role = client
        },
        hs = #hs{
            tls_state = ?TLS_HANDSHAKE_COMPLETE,
            server_name = ServerName,
            master_secret = MasterSecret,
            tls_transcript = Transcript,
            resumption_secret = ConfirmedSecret
        }
    } = State
) ->
    case quic_ticket:parse_new_session_ticket(Body) of
        {ok, #{max_early_data := MaxEarlyData}} when
            MaxEarlyData =/= 0, MaxEarlyData =/= 16#ffffffff
        ->
            %% RFC 9001 Section 4.6.1: the early_data extension carries
            %% only the 0xffffffff sentinel.
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION, <<"max_early_data_size other than 0xffffffff">>, State
            );
        {ok, #{
            lifetime := Lifetime,
            age_add := AgeAdd,
            nonce := Nonce,
            ticket := TicketData,
            max_early_data := MaxEarlyData
        }} ->
            %% The cipher is the same across levels; read it from the
            %% 1-RTT keys, which a ticket arriving after confirmation is
            %% protected with anyway.
            Cipher = ClientAppKeys#crypto_keys.cipher,

            %% resumption_master_secret, over the transcript up to the
            %% client Finished. Confirmation derived it and released what
            %% it is derived from; a ticket can also arrive before that.
            ResumptionSecret =
                case MasterSecret of
                    undefined ->
                        ConfirmedSecret;
                    _ ->
                        quic_ticket:derive_resumption_secret(
                            Cipher,
                            MasterSecret,
                            quic_crypto:transcript_hash(Cipher, Transcript),
                            <<>>
                        )
                end,

            %% Create session ticket record
            Ticket = #session_ticket{
                server_name =
                    case ServerName of
                        undefined -> <<"">>;
                        Name -> Name
                    end,
                ticket = TicketData,
                lifetime = Lifetime,
                age_add = AgeAdd,
                nonce = Nonce,
                resumption_secret = ResumptionSecret,
                max_early_data = MaxEarlyData,
                received_at = erlang:system_time(second),
                cipher = Cipher,
                alpn = ALPN,
                transport_params = remembered_transport_params(State#state.transport_params),
                verified_by = connection_trust(State),
                authenticated_until = (State#state.hs)#hs.authenticated_until
            },

            %% Store ticket
            TicketKey =
                case ServerName of
                    undefined -> <<"">>;
                    SN -> SN
                end,
            TicketStore = quic_ticket:store_ticket(
                TicketKey, Ticket, (State#state.hs)#hs.ticket_store
            ),

            %% Notify the owner, unless it is behind: the ticket stays in
            %% the store either way.
            #state{owner = Owner} = State,
            case owner_behind(State) of
                false -> Owner ! {quic, self(), {session_ticket, Ticket}};
                true -> ok
            end,

            State#state{
                hs = (State#state.hs)#hs{
                    ticket_store = TicketStore,
                    resumption_secret = ResumptionSecret
                }
            };
        {error, decode_error} ->
            send_tls_alert(?TLS_ALERT_DECODE_ERROR, State)
    end;
%% Client receives CertificateRequest from server (mutual TLS)
process_tls_message(
    _Level,
    ?TLS_CERTIFICATE_REQUEST,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = client}, hs = #hs{tls_state = ?TLS_AWAITING_CERT}} = State
) ->
    %% Update transcript and mark that server wants client certificate.
    %% Capture the advertised signature_algorithms so the client can
    %% pick a compatible CertificateVerify scheme.
    Transcript = <<((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary>>,
    case quic_tls:parse_certificate_request(Body) of
        {ok, #{signature_algorithms := PeerSigAlgs}} ->
            State#state{
                hs = (State#state.hs)#hs{
                    tls_transcript = Transcript,
                    cert_request_received = true,
                    peer_sig_algs = PeerSigAlgs
                }
            };
        {error, Reason} ->
            refuse_message(Reason, State)
    end;
%% Server receives client Certificate (when verify=true)
process_tls_message(
    _Level,
    ?TLS_CERTIFICATE,
    Body,
    OriginalMsg,
    #state{cfg = #conn_cfg{role = server}, hs = #hs{tls_state = ?TLS_AWAITING_CLIENT_CERT}} = State
) ->
    Transcript = <<((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary>>,
    case quic_tls:parse_certificate(Body) of
        {ok, #{certificates := [First | Rest]}} ->
            %% RFC 9846 §4.5.1.3: validate the client's certificate chain against
            %% our trust anchors before accepting it. Possession of the leaf's
            %% private key is checked next, on CertificateVerify; the signature
            %% check alone does not establish that the certificate is trusted.
            case quic_cert:validate_client(First, Rest, (State#state.cfg)#conn_cfg.cacerts) of
                ok ->
                    State#state{
                        hs = (State#state.hs)#hs{
                            tls_state = ?TLS_AWAITING_CLIENT_CERT_VERIFY,
                            tls_transcript = Transcript,
                            peer_cert = First,
                            peer_cert_chain = Rest
                        }
                    };
                {error, Reason} ->
                    reject_client_cert(Reason, State)
            end;
        {ok, #{certificates := []}} ->
            %% RFC 9846 §4.5.1.3: an empty client Certificate means the client has
            %% none. The server MAY continue without client auth or abort with
            %% certificate_required. Default to optional mTLS; only
            %% require_client_cert makes a client certificate mandatory.
            case (State#state.cfg)#conn_cfg.require_client_cert of
                true ->
                    reject_client_cert(no_certificate, State);
                false ->
                    State#state{
                        hs = (State#state.hs)#hs{
                            tls_state = ?TLS_AWAITING_CLIENT_FINISHED,
                            tls_transcript = Transcript,
                            peer_cert = undefined,
                            peer_cert_chain = []
                        }
                    }
            end;
        {error, Reason} ->
            refuse_message(Reason, State)
    end;
%% Server receives client CertificateVerify (when verify=true and client sent cert)
process_tls_message(
    _Level,
    ?TLS_CERTIFICATE_VERIFY,
    Body,
    OriginalMsg,
    #state{
        cfg = #conn_cfg{
            role = server
        },
        hs = #hs{
            tls_state = ?TLS_AWAITING_CLIENT_CERT_VERIFY,
            peer_cert = PeerCert
        }
    } = State
) when PeerCert =/= undefined ->
    %% Get cipher for transcript hash
    {ClientHsKeys, _} = (State#state.hs)#hs.handshake_keys,
    Cipher = ClientHsKeys#crypto_keys.cipher,

    %% Verify signature (transcript is BEFORE CertificateVerify)
    TranscriptHash = quic_crypto:transcript_hash(Cipher, (State#state.hs)#hs.tls_transcript),
    case quic_tls:parse_certificate_verify(Body) of
        {error, Reason} ->
            refuse_message(Reason, State);
        {ok, #{algorithm := Alg}} ->
            case
                cert_verify_scheme_offered(Alg, State) andalso
                    quic_tls:verify_certificate_verify(Body, PeerCert, TranscriptHash, client)
            of
                true ->
                    Transcript = <<
                        ((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary
                    >>,
                    State#state{
                        hs = (State#state.hs)#hs{
                            tls_state = ?TLS_AWAITING_CLIENT_FINISHED,
                            tls_transcript = Transcript
                        }
                    };
                false ->
                    %% Signature verification failed - send TLS decrypt_error alert
                    %% RFC 9846 Section 4.5.2: decrypt_error (51) for signature verification failure
                    ?LOG_DEBUG(#{what => client_cert_verify_failed}, ?QUIC_LOG_META),
                    send_tls_alert(?TLS_ALERT_DECRYPT_ERROR, State)
            end
    end;
process_tls_message(_Level, Type, _Body, _OriginalMsg, State) ->
    %% A message the handshake is not waiting for (RFC 9846 Section 4).
    ?LOG_DEBUG(
        #{what => unexpected_tls_message, type => Type, tls_state => (State#state.hs)#hs.tls_state},
        ?QUIC_LOG_META
    ),
    send_tls_alert(?TLS_ALERT_UNEXPECTED_MESSAGE, State).

%% Client: the server's Certificate, decoded. The chain and identity are
%% validated at CertificateVerify, where the signature also proves the
%% server holds the leaf's private key.
server_certificate(Certs, Transcript, State) ->
    {PeerCert, PeerCertChain} =
        case Certs of
            [First | Rest] -> {First, Rest};
            [] -> {undefined, []}
        end,
    State1 = State#state{
        hs = (State#state.hs)#hs{
            tls_state = ?TLS_AWAITING_CERT_VERIFY,
            tls_transcript = Transcript,
            peer_cert = PeerCert,
            peer_cert_chain = PeerCertChain
        }
    },
    case (State#state.cfg)#conn_cfg.verify andalso (PeerCert =:= undefined) of
        true ->
            %% verify enabled but server sent no certificate.
            ?LOG_DEBUG(#{what => server_sent_no_certificate}, ?QUIC_LOG_META),
            notify_owner({error, {certificate_invalid, no_certificate}}, State1),
            send_tls_alert(?TLS_ALERT_CERTIFICATE_REQUIRED, State1);
        false ->
            State1
    end.

%% RFC 9846 Section 4.5.2: the scheme of a CertificateVerify is one the
%% receiver offered in signature_algorithms: the configured list, or
%% the default when none is configured.
cert_verify_scheme_offered(Alg, #state{cfg = #conn_cfg{tls_sig_algs = undefined}}) ->
    lists:member(code_to_sig_alg(Alg), quic_tls_negotiation:default_sig_algs());
cert_verify_scheme_offered(Alg, #state{cfg = #conn_cfg{tls_sig_algs = SigAlgs}}) ->
    lists:member(code_to_sig_alg(Alg), SigAlgs).

unoffered_signature_scheme(Alg, State) ->
    ?LOG_ERROR(#{what => cert_verify_scheme_not_offered, scheme => Alg}, ?QUIC_LOG_META),
    notify_owner({error, {tls_alert, illegal_parameter}}, State),
    send_tls_alert(?TLS_ALERT_ILLEGAL_PARAMETER, State).

%% Client: the server's CertificateVerify, decoded, signed with Alg.
server_certificate_verify(Alg, Body, OriginalMsg, State) ->
    %% The signature is over the transcript up to and including
    %% Certificate, i.e. before this message is appended.
    {ClientHsKeys, _} = (State#state.hs)#hs.handshake_keys,
    Cipher = ClientHsKeys#crypto_keys.cipher,
    TranscriptHash = quic_crypto:transcript_hash(Cipher, (State#state.hs)#hs.tls_transcript),
    Transcript = <<((State#state.hs)#hs.tls_transcript)/binary, OriginalMsg/binary>>,
    %% Without `verify' the certificate's validity is not looked at.
    CheckedCert =
        case (State#state.cfg)#conn_cfg.verify of
            true -> (State#state.hs)#hs.peer_cert;
            false -> undefined
        end,
    Advance = State#state{
        hs = (State#state.hs)#hs{
            tls_state = ?TLS_AWAITING_FINISHED,
            tls_transcript = Transcript,
            authenticated_until = quic_ticket:authentication_end(CheckedCert),
            negotiated_scheme = code_to_sig_alg(Alg)
        }
    },
    verify_server_authentication(Body, TranscriptHash, Advance, State).

%% A handshake message the parser refused, answered with the alert it
%% names; anything that does not decode is a decode_error (RFC 9846
%% Section 6.2).
refuse_message(Reason, State) ->
    {Code, Name} = parse_alert(Reason),
    ?LOG_DEBUG(#{what => tls_message_refused, reason => Reason}, ?QUIC_LOG_META),
    case (State#state.cfg)#conn_cfg.role of
        client -> notify_owner({error, {tls_alert, Name}}, State);
        server -> ok
    end,
    send_tls_alert(Code, State).

parse_alert(protocol_version) -> {?TLS_ALERT_PROTOCOL_VERSION, protocol_version};
parse_alert(illegal_parameter) -> {?TLS_ALERT_ILLEGAL_PARAMETER, illegal_parameter};
parse_alert({duplicate_extension, _}) -> {?TLS_ALERT_ILLEGAL_PARAMETER, illegal_parameter};
parse_alert(psk_not_last) -> {?TLS_ALERT_ILLEGAL_PARAMETER, illegal_parameter};
parse_alert(missing_extension) -> {?TLS_ALERT_MISSING_EXTENSION, missing_extension};
parse_alert(_) -> {?TLS_ALERT_DECODE_ERROR, decode_error}.

%% A PSK handshake has no client certificate (RFC 9846 Section 4.4.2),
%% so a listener that requires one takes no external PSK: it answers
%% with a full handshake that asks for the certificate.
offered_external_psk(_ClientHelloInfo, _PskConfig, #state{
    cfg = #conn_cfg{require_client_cert = true}
}) ->
    none;
offered_external_psk(ClientHelloInfo, PskConfig, _State) ->
    quic_tls_negotiation:known_external_psk(ClientHelloInfo, PskConfig).

%% External PSKs are SHA-256 (RFC 9846 §4.3.11).
external_psk_hash({ok, _KnownPsk}) -> sha256;
external_psk_hash(none) -> undefined.

%% @private Continue a server-side ClientHello once the key-exchange
%% group is settled (direct or post-HRR). SelectedGroup is the agreed
%% named group; ClientPubKey is the client's key_share for it.
do_server_client_hello(
    SelectedGroup, ClientPubKey, Cipher, KnownPsk, ClientHelloInfo, OriginalMsg, State0In
) ->
    %% Remember the client's offered signature schemes for the server's
    %% CertificateVerify negotiation, then resolve the server cert (static
    %% or via the per-SNI callback) before any cert-path work runs.
    StateSig = State0In#state{
        hs = (State0In#state.hs)#hs{
            peer_sig_algs = maps:get(signature_algorithms, ClientHelloInfo, []),
            peer_psk_dhe_ke = lists:member(
                psk_dhe_ke, maps:get(psk_key_exchange_modes, ClientHelloInfo, [])
            ),
            %% The tickets this connection issues are bound to it.
            server_name = maps:get(server_name, ClientHelloInfo, undefined)
        }
    },
    case resolve_server_cert(ClientHelloInfo, StateSig) of
        {error, Phrase} ->
            send_tls_alert(?TLS_ALERT_HANDSHAKE_FAILURE, Phrase, StateSig);
        {ok, State} ->
            ALPN = negotiate_alpn(maps:get(alpn_protocols, ClientHelloInfo, []), State),
            case run_alpn_handler(ALPN, State) of
                {error, Phrase} ->
                    send_tls_alert(?TLS_ALERT_HANDSHAKE_FAILURE, Phrase, State);
                {ok, StateOwned} ->
                    do_server_client_hello_cont(
                        SelectedGroup,
                        ClientPubKey,
                        Cipher,
                        KnownPsk,
                        ClientHelloInfo,
                        OriginalMsg,
                        ALPN,
                        StateOwned
                    )
            end
    end.

%% @private Continue the ClientHello once the server cert/key are settled.
do_server_client_hello_cont(
    SelectedGroup, ClientPubKey, Cipher, KnownPsk, ClientHelloInfo, OriginalMsg, ALPN, State
) ->
    ClientRandom = maps:get(random, ClientHelloInfo, undefined),
    SessionId = maps:get(session_id, ClientHelloInfo, <<>>),
    %% Check for PSK (0-RTT/resumption/external)
    PSKInfo = maps:get(pre_shared_key, ClientHelloInfo, undefined),
    HrrSent = (State#state.hs)#hs.hrr_sent,
    %% No early data after a HelloRetryRequest (RFC 9846 Section 4.3.10).
    WantsEarlyData = maps:get(early_data, ClientHelloInfo, false) andalso not HrrSent,
    %% message_hash(CH1) and the HRR, which the binder also covers.
    BinderPrefix =
        case HrrSent of
            true -> (State#state.hs)#hs.tls_transcript;
            false -> <<>>
        end,

    %% TLS 1.3 external PSK selection (RFC 9846 §4.3.11).
    %% Validate pre_shared_key placement, lookup identity, verify
    %% binder. On match the server skips the cert path and uses
    %% the PSK secret in the early_secret derivation below.
    ExternalPskResult = quic_tls:select_psk(
        ClientHelloInfo, BinderPrefix, OriginalMsg, KnownPsk, [psk_dhe_ke, psk_ke], Cipher
    ),

    HashLen0 =
        case Cipher of
            aes_256_gcm -> 48;
            _ -> 32
        end,
    ZeroPSK = <<0:HashLen0/unit:8>>,

    %% Derive early secret. External-PSK selection wins over
    %% resumption-PSK, which wins over the standard zero-PSK path.
    {EarlyKeys, EarlySecret, SelectedPsk, ResumedTicket} =
        case ExternalPskResult of
            {ok, #{secret := PSKSecret, mode := Mode} = Sel} ->
                Selected = #{
                    identity => maps:get(identity, Sel),
                    identity_idx => maps:get(identity_idx, Sel),
                    secret => PSKSecret,
                    mode => Mode,
                    source => external
                },
                {
                    undefined,
                    quic_crypto:derive_early_secret(Cipher, PSKSecret),
                    Selected,
                    undefined
                };
            none ->
                case PSKInfo of
                    #{identities := [{Identity, _Age} | _], binders := [Binder | _]} ->
                        case
                            resume_ticket(
                                Identity,
                                Binder,
                                Cipher,
                                {BinderPrefix, OriginalMsg},
                                ClientHelloInfo,
                                State
                            )
                        of
                            {ok, PSK, Ticket} ->
                                ES = quic_crypto:derive_early_secret(Cipher, PSK),
                                %% The ticket's PSK carries the whole
                                %% handshake (psk_dhe_ke), so the cert
                                %% flight is skipped; before, it only
                                %% fed the 0-RTT keys and the
                                %% handshake fell back to a full
                                %% cert exchange on a zero PSK.
                                Selected = #{
                                    identity => Identity,
                                    identity_idx => 0,
                                    secret => PSK,
                                    mode => psk_dhe_ke,
                                    source => ticket
                                },
                                EK =
                                    case WantsEarlyData of
                                        true ->
                                            ClientHelloHash =
                                                quic_crypto:transcript_hash(
                                                    Cipher, OriginalMsg
                                                ),
                                            ETS =
                                                quic_crypto:derive_client_early_traffic_secret(
                                                    Cipher, ES, ClientHelloHash
                                                ),
                                            {Key, IV, HP} =
                                                quic_keys:derive_keys(
                                                    ETS, Cipher, State#state.version
                                                ),
                                            EKeys = #crypto_keys{
                                                key = Key,
                                                iv = IV,
                                                hp = HP,
                                                cipher = Cipher
                                            },
                                            {EKeys, Ticket#session_ticket.resumption_secret};
                                        false ->
                                            undefined
                                    end,
                                {EK, ES, Selected, Ticket};
                            bad_binder ->
                                ?LOG_DEBUG(
                                    #{what => resumption_psk_binder_failed},
                                    ?QUIC_LOG_META
                                ),
                                alert_and_exit(?TLS_ALERT_DECRYPT_ERROR, State, decrypt_error);
                            error ->
                                %% Unknown or expired ticket: fall back to a
                                %% full handshake (RFC 9846 §4.3.11).
                                {undefined, quic_crypto:derive_early_secret(Cipher, ZeroPSK),
                                    undefined, undefined}
                        end;
                    _ ->
                        {undefined, quic_crypto:derive_early_secret(Cipher, ZeroPSK), undefined,
                            undefined}
                end;
            {error, bad_binder} ->
                %% Bail out via exit/1; the handler returning
                %% here is impossible because the case can't
                %% produce a valid tuple. Elvis prefers exit
                %% over throw.
                ?LOG_DEBUG(
                    #{what => psk_binder_verification_failed},
                    ?QUIC_LOG_META
                ),
                alert_and_exit(?TLS_ALERT_DECRYPT_ERROR, State, decrypt_error)
        end,

    %% A resumed client sends no certificate: it is still the one that
    %% authenticated when the first ticket was issued.
    {ResumedCert, ResumedUntil} =
        case ResumedTicket of
            undefined ->
                {undefined, undefined};
            _ ->
                {
                    ResumedTicket#session_ticket.peer_cert,
                    quic_ticket:authenticated_until(ResumedTicket)
                }
        end,

    %% Server side of the key exchange for the negotiated group: an
    %% ECDHE keygen + ECDH for classical groups, an ML-KEM
    %% encapsulation + ECDH for the hybrid group.
    {ServerPubKey, ServerPrivKey, SharedSecret} =
        case quic_crypto:server_key_exchange(SelectedGroup, ClientPubKey) of
            {error, illegal_parameter} ->
                %% Client share doesn't fit the group it named.
                ?LOG_DEBUG(
                    #{what => bad_key_share, group => SelectedGroup},
                    ?QUIC_LOG_META
                ),
                alert_and_exit(?TLS_ALERT_ILLEGAL_PARAMETER, State, illegal_parameter);
            Exchange ->
                Exchange
        end,

    %% Build ServerHello. For PSK handshakes the ServerHello
    %% carries `selected_psk_identity'; for psk_ke it also
    %% omits key_share (RFC 9846 §4.3.9).
    ServerHelloOpts0 = #{
        cipher_suite => quic_tls_negotiation:cipher_atom_to_code(Cipher),
        key_pair => {ServerPubKey, ServerPrivKey},
        key_share_group => SelectedGroup,
        session_id => SessionId
    },
    ServerHelloOpts =
        case SelectedPsk of
            undefined ->
                ServerHelloOpts0;
            #{identity_idx := Idx, mode := SelMode} ->
                ServerHelloOpts0#{
                    selected_psk_identity => Idx,
                    selected_psk_mode => SelMode
                }
        end,
    {ServerHello, _ServerPrivKey2} = quic_tls:build_server_hello(ServerHelloOpts),

    %% Transcript base: empty for a first ClientHello, or the
    %% synthetic-message_hash + HRR prefix on a post-HRR retry
    %% (already stored in tls_transcript when the HRR was sent).
    Transcript0 =
        case (State#state.hs)#hs.hrr_sent of
            true -> (State#state.hs)#hs.tls_transcript;
            false -> <<>>
        end,
    Transcript = <<Transcript0/binary, OriginalMsg/binary, ServerHello/binary>>,
    TranscriptHash = quic_crypto:transcript_hash(Cipher, Transcript),

    %% Derive handshake secrets. psk_ke (PSK-only) uses zero IKM
    %% per RFC 9846 §7.1; psk_dhe_ke and standard handshakes use
    %% the ECDHE shared secret.
    HandshakeSecret =
        case SelectedPsk of
            #{mode := psk_ke} ->
                quic_crypto:derive_handshake_secret_psk_only(Cipher, EarlySecret);
            _ ->
                quic_crypto:derive_handshake_secret(
                    Cipher, EarlySecret, SharedSecret
                )
        end,

    ClientHsSecret = quic_crypto:derive_client_handshake_secret(
        Cipher, HandshakeSecret, TranscriptHash
    ),
    ServerHsSecret = quic_crypto:derive_server_handshake_secret(
        Cipher, HandshakeSecret, TranscriptHash
    ),

    %% Derive handshake keys
    {ClientKey, ClientIV, ClientHP} = quic_keys:derive_keys(
        ClientHsSecret, Cipher, State#state.version
    ),
    {ServerKey, ServerIV, ServerHP} = quic_keys:derive_keys(
        ServerHsSecret, Cipher, State#state.version
    ),

    ClientHsKeys = #crypto_keys{
        key = ClientKey, iv = ClientIV, hp = ClientHP, cipher = Cipher
    },
    ServerHsKeys = #crypto_keys{
        key = ServerKey, iv = ServerIV, hp = ServerHP, cipher = Cipher
    },

    State0 = State#state{
        alpn = ALPN,
        hs = (State#state.hs)#hs{
            tls_state = ?TLS_AWAITING_CLIENT_FINISHED,
            tls_transcript = Transcript,
            tls_private_key = ServerPrivKey,
            tls_group = SelectedGroup,
            negotiated_group = SelectedGroup,
            handshake_secret = HandshakeSecret,
            client_hs_secret = ClientHsSecret,
            tls_ch1_random = ClientRandom,
            server_hs_secret = ServerHsSecret,
            handshake_keys = {ClientHsKeys, ServerHsKeys},
            early_keys = EarlyKeys,
            early_data_accepted = (EarlyKeys =/= undefined andalso WantsEarlyData),
            peer_cert = ResumedCert,
            authenticated_until = ResumedUntil,
            selected_psk = SelectedPsk
        }
    },
    keylog_handshake((State#state.hs)#hs.tls_ch1_random, ClientHsSecret, ServerHsSecret),
    keylog_handshake(ClientRandom, ClientHsSecret, ServerHsSecret),
    %% Negotiate the CertificateVerify scheme up front (cert
    %% path only). No common scheme is fatal (RFC 9846 §4.5.2).
    case negotiate_cert_verify(SelectedPsk, State0) of
        {error, no_common_sig_alg} ->
            send_tls_alert(
                ?TLS_ALERT_HANDSHAKE_FAILURE,
                <<"no common signature algorithm">>,
                State0
            );
        {error, no_certificate} ->
            %% A server with PSKs only, and none of them offered (RFC 9846
            %% Sections 4.2.1 and 6.2).
            ?LOG_DEBUG(#{what => no_psk_selected}, ?QUIC_LOG_META),
            Alert =
                case PSKInfo of
                    undefined -> ?TLS_ALERT_HANDSHAKE_FAILURE;
                    _ -> ?TLS_ALERT_UNKNOWN_PSK_IDENTITY
                end,
            send_tls_alert(Alert, State0);
        {ok, CVCode, CVScheme} ->
            State0b = State0#state{
                hs = (State0#state.hs)#hs{
                    cert_verify_code = CVCode,
                    negotiated_scheme = CVScheme
                }
            },
            %% The idle timeout now depends on the peer's max_idle_timeout.
            State1 = set_idle_timer(
                apply_peer_transport_params(peer_transport_params(ClientHelloInfo), State0b)
            ),
            State2 = send_server_hello(ServerHello, State1),
            State3 = server_handshake_flight(Cipher, TranscriptHash, State2),
            maybe_emit_pending_close(State3)
    end.

%% RFC 9001 Section 8.1: with ALPN in use, a connection that negotiates
%% no application protocol is closed. A server with no protocols
%% configured agrees on one by other means.
negotiate_alpn(_ClientALPN, #state{cfg = #conn_cfg{alpn_list = []}}) ->
    undefined;
negotiate_alpn(ClientALPN, #state{cfg = #conn_cfg{alpn_list = ALPNList}} = State) ->
    case quic_tls_negotiation:negotiate_alpn(ClientALPN, ALPNList) of
        undefined ->
            alert_and_exit(?TLS_ALERT_NO_APPLICATION_PROTOCOL, State, no_application_protocol);
        ALPN ->
            ALPN
    end.

%% Runs before any stream data can be decoded: neither 1-RTT nor 0-RTT
%% keys exist yet, so the new owner sees every event.
run_alpn_handler(_ALPN, #state{cfg = #conn_cfg{alpn_handler = undefined}} = State) ->
    {ok, State};
run_alpn_handler(undefined, State) ->
    {ok, State};
run_alpn_handler(ALPN, #state{cfg = #conn_cfg{alpn_handler = Fn}} = State) ->
    try call_alpn_handler(Fn, ALPN, State) of
        {ok, Owner} when is_pid(Owner) ->
            {ok, held_by_handler(reown(State, Owner))};
        Other ->
            ?LOG_DEBUG(
                #{what => alpn_handler_rejected, alpn => ALPN, result => quic_redact:term(Other)},
                ?QUIC_LOG_META
            ),
            {error, <<"alpn handler rejected the connection">>}
    catch
        Class:Reason:Stack ->
            ?LOG_WARNING(
                #{
                    what => alpn_handler_failed,
                    alpn => ALPN,
                    class => Class,
                    reason => quic_redact:term(Reason),
                    stacktrace => quic_redact:stack(Stack)
                },
                ?QUIC_LOG_META
            ),
            {error, <<"alpn handler failed">>}
    end.

%% A hold the handler asked for (quic_h3:accept/2) is a cast to this very
%% process, already in its mailbox: apply it before the 0-RTT packets of
%% the same datagram open streams.
held_by_handler(State) ->
    receive
        {'$gen_cast', hold_peer_streams} ->
            State#state{hold_peer_streams = true};
        {'$gen_cast', {hold_peer_streams, App}} ->
            State#state{hold_peer_streams = application(App, State)}
    after 0 -> State
    end.

%% The 3-argument form also gets the current owner: the one a
%% connection_handler chose, which the listener sets before this runs.
call_alpn_handler(Fn, ALPN, _State) when is_function(Fn, 2) ->
    Fn(self(), ALPN);
call_alpn_handler(Fn, ALPN, #state{owner = Owner}) when is_function(Fn, 3) ->
    Fn(self(), ALPN, Owner).

check_negotiated_alpn(_ALPN, #state{cfg = #conn_cfg{alpn_list = []}}) ->
    ok;
check_negotiated_alpn(ALPN, #state{cfg = #conn_cfg{alpn_list = ALPNList}} = State) ->
    case lists:member(ALPN, ALPNList) of
        true -> ok;
        false -> alert_and_exit(?TLS_ALERT_NO_APPLICATION_PROTOCOL, State, no_application_protocol)
    end.

%% @private Select the server cert/key for this handshake. With no
%% `sni_callback' the static cert configured on the listener is kept.
%% Otherwise the callback is invoked with the ClientHello server_name
%% (RFC 6066 §3); its cert/key/chain override the static ones. A
%% rejection, malformed result, or raised exception fails the handshake.
resolve_server_cert(_ClientHelloInfo, #state{cfg = #conn_cfg{sni_callback = undefined}} = State) ->
    {ok, State};
resolve_server_cert(ClientHelloInfo, #state{cfg = #conn_cfg{sni_callback = Fn}} = State) ->
    ServerName = maps:get(server_name, ClientHelloInfo, undefined),
    try Fn(ServerName) of
        {ok, #{cert := Cert, key := Key} = CertMap} when is_binary(Cert) ->
            {ok, State#state{
                hs = (State#state.hs)#hs{
                    server_cert = Cert,
                    server_private_key = Key,
                    server_cert_chain = maps:get(cert_chain, CertMap, [])
                }
            }};
        Other ->
            ?LOG_DEBUG(
                #{
                    what => sni_callback_rejected,
                    server_name => ServerName,
                    result => quic_redact:term(Other)
                },
                ?QUIC_LOG_META
            ),
            {error, <<"sni callback rejected server name">>}
    catch
        Class:Reason:Stack ->
            ?LOG_WARNING(
                #{
                    what => sni_callback_failed,
                    server_name => ServerName,
                    class => Class,
                    reason => quic_redact:error_tag(Reason),
                    stacktrace => quic_redact:stack(Stack)
                },
                ?QUIC_LOG_META
            ),
            {error, <<"sni callback failed">>}
    end.

%% @private Choose the server's CertificateVerify scheme. PSK
%% handshakes need none. Cert handshakes intersect the key's schemes
%% with the client's offer; no overlap is fatal, and so is having no
%% certificate.
negotiate_cert_verify(SelectedPsk, _State) when SelectedPsk =/= undefined ->
    {ok, undefined, undefined};
negotiate_cert_verify(_None, #state{hs = #hs{server_private_key = undefined}}) ->
    {error, no_certificate};
negotiate_cert_verify(_None, State) ->
    case
        select_signature_algorithm(
            (State#state.hs)#hs.server_private_key,
            (State#state.cfg)#conn_cfg.tls_sig_algs,
            (State#state.hs)#hs.peer_sig_algs
        )
    of
        error -> {error, no_common_sig_alg};
        Code -> {ok, Code, code_to_sig_alg(Code)}
    end.

%% @private Send a HelloRetryRequest for SelectedGroup and arm the
%% server to receive the client's second ClientHello. The transcript
%% is reset to the synthetic message_hash(CH1) + HRR per RFC 9846
%% §4.1. No handshake keys exist yet, so HRR ships at Initial level.
send_hello_retry_request(SelectedGroup, Cipher, SessionId, OriginalMsg, State) ->
    CH1Hash = quic_crypto:transcript_hash(Cipher, OriginalMsg),
    Prefix = quic_crypto:hrr_transcript_prefix(Cipher, CH1Hash),
    HRR = quic_tls:build_hello_retry_request(
        SessionId, quic_tls_negotiation:cipher_atom_to_code(Cipher), SelectedGroup
    ),
    Transcript = <<Prefix/binary, HRR/binary>>,
    State1 = State#state{
        hs = (State#state.hs)#hs{
            hrr_sent = true,
            hrr_group = SelectedGroup,
            tls_transcript = Transcript,
            initial_tx_off = byte_size(HRR)
        }
    },
    send_initial_packet(quic_frame:encode({crypto, 0, HRR}), [{crypto, 0, HRR}], State1).

%% Client: the ServerHello repeats the HelloRetryRequest's suite (RFC 9846 §4.2.4).
server_hello_suite_fits(Cipher, _ServerHello, #hs{hrr_cipher = HrrCipher}) when
    HrrCipher =/= undefined, HrrCipher =/= Cipher
->
    false;
%% An accepted PSK comes with a suite of its hash (RFC 9846 §4.3.11).
server_hello_suite_fits(Cipher, #{selected_psk_identity := Idx}, #hs{tls_ch1_opts = Opts}) when
    is_integer(Idx)
->
    case offered_psk_hash(Opts) of
        undefined -> true;
        Hash -> (quic_crypto:cipher_to_hash(Cipher) =:= Hash)
    end;
server_hello_suite_fits(_Cipher, _ServerHello, _HS) ->
    true.

%% External PSKs are SHA-256; a ticket has the hash it was issued under.
offered_psk_hash(#{external_psk := _}) ->
    sha256;
offered_psk_hash(#{session_ticket := #session_ticket{cipher = Cipher}}) ->
    quic_crypto:cipher_to_hash(Cipher);
offered_psk_hash(_Opts) ->
    undefined.

%% @private Client-side HelloRetryRequest handling (RFC 9846 §4.2.4).
%% Validates the one-HRR and group rules, rebuilds CH2 reusing CH1's
%% random + session_id, and rewrites the transcript to the synthetic
%% message_hash(CH1) + HRR prefix.
handle_hello_retry_request(
    #{cipher := Cipher, selected_group := HrrGroup, cookie := Cookie}, HrrMsg, State
) ->
    Ch1Opts = (State#state.hs)#hs.tls_ch1_opts,
    SentGroup = (State#state.hs)#hs.tls_group,
    SelGroup =
        case HrrGroup of
            undefined -> SentGroup;
            _ -> HrrGroup
        end,
    #conn_cfg{tls_groups = Groups, cipher_preference = Ciphers} = State#state.cfg,
    Offered = lists:member(SelGroup, Groups) andalso lists:member(Cipher, Ciphers),
    %% RFC 9846 Section 4.2.4: a retry must change the ClientHello.
    Changes = (SelGroup =/= SentGroup) orelse (Cookie =/= undefined),
    case {(State#state.hs)#hs.hrr_sent, Offered andalso Changes} of
        {true, _} ->
            %% A second HRR is illegal (RFC 9846 §4.2.4).
            notify_owner({error, {tls_alert, unexpected_message}}, State),
            send_tls_alert(?TLS_ALERT_UNEXPECTED_MESSAGE, State);
        {_, false} ->
            %% A group or suite we never offered, or nothing to change.
            notify_owner({error, {tls_alert, illegal_parameter}}, State),
            send_tls_alert(?TLS_ALERT_ILLEGAL_PARAMETER, State);
        {false, true} ->
            %% Synthetic transcript: message_hash(CH1) || HRR. The
            %% current transcript holds exactly CH1.
            CH1Hash = quic_crypto:transcript_hash(Cipher, (State#state.hs)#hs.tls_transcript),
            Prefix = quic_crypto:hrr_transcript_prefix(Cipher, CH1Hash),
            BaseTranscript = <<Prefix/binary, HrrMsg/binary>>,

            %% Rebuild CH2: same random + session_id, key_share moved
            %% to the server-selected group, the cookie echoed, a PSK
            %% binder over the new transcript and no early_data.
            %% supported_groups stays.
            KeyShareOpts =
                case HrrGroup of
                    undefined -> Ch1Opts;
                    _ -> (maps:remove(key_pair, Ch1Opts))#{key_share_group => SelGroup}
                end,
            Ch2Opts = KeyShareOpts#{
                retry_random => (State#state.hs)#hs.tls_ch1_random,
                retry_session_id => <<>>,
                hrr_transcript => BaseTranscript,
                cookie => Cookie
            },
            {CH2, PrivKey, _Random} = quic_tls:build_client_hello(Ch2Opts),
            Transcript = <<BaseTranscript/binary, CH2/binary>>,

            %% RFC 9001 Section 4.6.2: a server that sends a
            %% HelloRetryRequest always rejects 0-RTT.
            Rejected =
                case (State#state.hs)#hs.early_keys of
                    undefined -> State;
                    _ -> reject_zero_rtt(State)
                end,
            Off = (Rejected#state.hs)#hs.initial_tx_off,
            State1 = Rejected#state{
                hs = (Rejected#state.hs)#hs{
                    hrr_sent = true,
                    hrr_group = SelGroup,
                    hrr_cipher = Cipher,
                    tls_group = SelGroup,
                    tls_private_key = PrivKey,
                    tls_transcript = Transcript,
                    initial_tx_off = Off + byte_size(CH2)
                }
            },
            send_initial_crypto(CH2, Off, State1)
    end.

%%====================================================================
%% Handshake flight retransmission
%%
%% The client retains its Certificate(+CertificateVerify)+Finished flight
%% and resends it until the handshake is confirmed. Nothing here is PMTU,
%% where these two used to sit.
%%====================================================================

%% The flight is acknowledged (HANDSHAKE_DONE, or a 1-RTT ack that only a
%% server holding our Finished could have sent): stop holding it for the
%% handshake-space probe to pick up.
clear_hs_flight(State) ->
    State#state{hs = (State#state.hs)#hs{client_hs_flight = undefined}}.

%%====================================================================
%% Internal Functions - Stream Processing
%%====================================================================

process_stream_data(StreamId, Offset, Data, Fin, State) ->
    #state{cfg = #conn_cfg{role = Role}} = State,

    %% RFC 9000 Section 2.1: Validate stream direction
    %% Cannot receive on locally-initiated unidirectional streams
    case validate_receive_stream(StreamId, Role) of
        {error, Reason} ->
            ?LOG_DEBUG(
                #{what => invalid_receive_stream, stream_id => StreamId, reason => Reason},
                ?QUIC_LOG_META
            ),
            % Silently ignore (could send STREAM_STATE_ERROR)
            State;
        ok ->
            case exceeds_stream_limit(StreamId, State) of
                true -> stream_limit_close(State);
                false -> process_stream_data_validated(StreamId, Offset, Data, Fin, State)
            end
    end.

%% Validate that we can receive on this stream
validate_receive_stream(StreamId, Role) ->
    IsUni = (StreamId band 2) =/= 0,
    IsLocallyInitiated =
        case Role of
            client -> (StreamId band 1) =:= 0;
            server -> (StreamId band 1) =:= 1
        end,
    case {IsUni, IsLocallyInitiated} of
        {true, true} ->
            %% Cannot receive on our own unidirectional stream
            {error, stream_state_error};
        _ ->
            ok
    end.

process_stream_data_validated(StreamId, Offset, Data, Fin, State) ->
    NotInMap = not is_map_key(StreamId, State#state.streams),
    case NotInMap andalso stream_reclaimed(StreamId, (State#state.cfg)#conn_cfg.role, State) of
        true ->
            %% Late/retransmitted frame for an already-reclaimed stream. Stream
            %% ids are never reused (RFC 9000 §2.1), so this is never a new
            %% stream; ignore it rather than resurrecting the record.
            State;
        false ->
            case
                NotInMap andalso stream_locally_initiated(StreamId, (State#state.cfg)#conn_cfg.role)
            of
                true ->
                    %% The peer sent STREAM data for one of our locally-initiated
                    %% stream ids that we never opened (RFC 9000 §3.2). The peer
                    %% cannot open our streams: STREAM_STATE_ERROR.
                    stream_state_error_close(
                        StreamId, <<"data for unopened local stream">>, State
                    );
                false ->
                    do_process_stream_data_validated(StreamId, Offset, Data, Fin, State)
            end
    end.

%% Close the connection with STREAM_STATE_ERROR for a frame that references a
%% stream in a way the peer is not allowed to.
stream_state_error_close(StreamId, Reason, State) ->
    ?LOG_DEBUG(
        #{what => stream_state_error, stream_id => StreamId, reason => Reason}, ?QUIC_LOG_META
    ),
    close_with_transport_error(?QUIC_STREAM_STATE_ERROR, Reason, State).

do_process_stream_data_validated(StreamId, Offset, Data, Fin, State) ->
    %% If the peer sent RESET_STREAM_AT, it aborted beyond ReliableSize: data at
    %% or after the boundary must not be delivered (clamp), and a frame fully
    %% beyond it is dropped outright.
    case clamp_recv_reset_at(StreamId, Offset, Data, Fin, State) of
        drop ->
            State;
        final_size_error ->
            close_with_transport_error(
                ?QUIC_FINAL_SIZE_ERROR, <<"stream data past its final size">>, State
            );
        {ClampedData, ClampedFin} ->
            do_process_stream_data_buffered(StreamId, Offset, ClampedData, ClampedFin, State)
    end.

%% Drop data at/after recv_reset_at, truncate a straddling chunk to the boundary
%% (clearing Fin). Returns drop | final_size_error | {Data, Fin}.
clamp_recv_reset_at(StreamId, Offset, Data, Fin, State) ->
    End = Offset + byte_size(Data),
    case maps:find(StreamId, State#state.streams) of
        %% Past the final size, or a FIN that moves it (draft-ietf-quic-reliable-stream-reset-11 Section 5.2).
        {ok, #stream_state{recv_reset_at = R, final_size = FS}} when
            R =/= undefined andalso (End > FS orelse (Fin andalso End =/= FS))
        ->
            final_size_error;
        {ok, #stream_state{recv_reset_at = R}} when R =/= undefined ->
            if
                Offset >= R -> drop;
                Offset + byte_size(Data) =< R -> {Data, Fin};
                true -> {binary:part(Data, 0, R - Offset), false}
            end;
        _ ->
            {Data, Fin}
    end.

recv_reset_at_met(#stream_state{recv_reset_at = R}, Off) ->
    R =/= undefined andalso Off >= R.

%% Lean path for the dominant bulk shape: existing stream, exactly
%% in-order, empty reassembly buffer, no FIN in sight, no pending reset,
%% both flow-control windows comfortably open (so neither
%% MAX_STREAM_DATA nor MAX_DATA fires). One stream-record update and one
%% map put. Every other shape takes the general path below with
%% identical semantics; on bulk flows 97+ percent of frames land here.
do_process_stream_data_buffered(StreamId, Offset, Data, false = Fin, State) ->
    case State#state.streams of
        #{
            StreamId := #stream_state{
                recv_offset = Offset,
                recv_max_data = RecvMaxData,
                final_size = undefined,
                recv_reset_at = undefined,
                recv_buffer = RB
            } = Stream
        } ->
            DataSize = byte_size(Data),
            EndOffset = Offset + DataSize,
            NewDataReceived = State#state.data_received + DataSize,
            HalfWindow = (State#state.cfg)#conn_cfg.fc_max_receive_window div 2,
            case
                DataSize > 0 andalso
                    gb_trees:is_empty(RB) andalso
                    RecvMaxData - EndOffset >= HalfWindow andalso
                    State#state.max_data_local - NewDataReceived >= HalfWindow andalso
                    State#state.recv_buffer_bytes + DataSize =< ?MAX_RECV_BUFFER_BYTES
            of
                true ->
                    PendDeliver = deliver_stream_data(StreamId, Data, false, State),
                    State#state{
                        streams = maps:put(
                            StreamId,
                            Stream#stream_state{recv_offset = EndOffset},
                            State#state.streams
                        ),
                        data_received = NewDataReceived,
                        pend_deliver = PendDeliver
                    };
                false ->
                    do_process_stream_data_slow(StreamId, Offset, Data, Fin, State)
            end;
        _ ->
            do_process_stream_data_slow(StreamId, Offset, Data, Fin, State)
    end;
do_process_stream_data_buffered(StreamId, Offset, Data, Fin, State) ->
    do_process_stream_data_slow(StreamId, Offset, Data, Fin, State).

%% RFC 9000 Section 3.2: once the peer has reset a stream its data is not
%% delivered, and its final size is already counted against connection
%% flow control. A late STREAM frame within that size is dropped.
do_process_stream_data_slow(StreamId, Offset, Data, Fin, State) ->
    case maps:find(StreamId, State#state.streams) of
        {ok, #stream_state{
            state = reset, recv_done = true, recv_reset_at = undefined, final_size = FS
        }} when
            is_integer(FS), Offset + byte_size(Data) =< FS
        ->
            State;
        _ ->
            process_stream_data_slow(StreamId, Offset, Data, Fin, State)
    end.

process_stream_data_slow(StreamId, Offset, Data, Fin, State) ->
    #state{
        owner = Owner,
        streams = Streams,
        max_data_local = MaxDataLocal,
        data_received = DataReceived,
        recv_buffer_bytes = RecvBufferBytes
    } = State,

    DataSize = byte_size(Data),

    %% Get or create stream state
    Stream =
        case maps:find(StreamId, Streams) of
            {ok, S} ->
                S;
            error ->
                %% New stream from peer - notify owner
                Owner ! {quic, self(), {stream_opened, StreamId}},
                new_peer_stream(StreamId, State)
        end,

    %% RFC 9000 Section 4.1: Check receive flow control limits BEFORE buffering
    EndOffset = Offset + DataSize,
    RecvMaxData = Stream#stream_state.recv_max_data,

    %% Check if this would exceed our receive buffer limit (malicious peer protection)
    RecvBuffer =
        case Stream#stream_state.recv_buffer of
            undefined -> gb_trees:empty();
            B -> B
        end,
    CurrentOffset = Stream#stream_state.recv_offset,
    Highest = highest_received(Stream),
    NewBytes = max(0, EndOffset - Highest),

    %% What buffering this frame can add, including a longer chunk that
    %% replaces a shorter one at an offset already held.
    BufferGrowth =
        case Offset < CurrentOffset of
            true ->
                0;
            false ->
                case gb_trees:lookup(Offset, RecvBuffer) of
                    {value, Existing} -> max(0, DataSize - byte_size(Existing));
                    none -> DataSize + ?REASSEMBLY_ENTRY_BYTES
                end
        end,
    BufferOverflow =
        BufferGrowth > 0 andalso RecvBufferBytes + BufferGrowth > ?MAX_RECV_BUFFER_BYTES,

    case {EndOffset > RecvMaxData, DataReceived + NewBytes > MaxDataLocal, BufferOverflow} of
        {true, _, _} ->
            %% Stream-level flow control violation - RFC 9000 Section 4.1
            ?LOG_DEBUG(
                #{
                    what => stream_flow_control_violation,
                    stream_id => StreamId,
                    end_offset => EndOffset,
                    recv_max_data => RecvMaxData
                },
                ?QUIC_LOG_META
            ),
            %% Send FLOW_CONTROL_ERROR and close connection
            close_with_transport_error(
                ?QUIC_FLOW_CONTROL_ERROR, <<"stream flow control violation">>, State
            );
        {_, true, _} ->
            %% Connection-level flow control violation - RFC 9000 Section 4.1
            ?LOG_DEBUG(
                #{
                    what => connection_flow_control_violation,
                    recv => DataReceived + NewBytes,
                    max => MaxDataLocal
                },
                ?QUIC_LOG_META
            ),
            %% Send FLOW_CONTROL_ERROR and close connection
            close_with_transport_error(
                ?QUIC_FLOW_CONTROL_ERROR, <<"connection flow control violation">>, State
            );
        {_, _, true} ->
            %% Receive buffer overflow - malicious peer sending too much out-of-order data
            ?LOG_DEBUG(
                #{
                    what => recv_buffer_overflow,
                    stream_id => StreamId,
                    recv_buffer_bytes => RecvBufferBytes,
                    data_size => DataSize,
                    max_bytes => ?MAX_RECV_BUFFER_BYTES
                },
                ?QUIC_LOG_META
            ),
            %% Send FLOW_CONTROL_ERROR and close connection
            close_with_transport_error(?QUIC_FLOW_CONTROL_ERROR, <<"recv buffer overflow">>, State);
        _ ->
            %% Flow control OK - check final size consistency before buffering

            %% RFC 9000 Section 4.5: once a FIN has fixed the final size it
            %% cannot move, and nothing may lie beyond it.
            ExistingFinalSize = Stream#stream_state.final_size,
            FinalSizeError =
                (ExistingFinalSize =/= undefined andalso
                    ((Fin andalso ExistingFinalSize =/= EndOffset) orelse
                        EndOffset > ExistingFinalSize)) orelse
                    (Fin andalso EndOffset < Highest),

            case FinalSizeError of
                true ->
                    ?LOG_DEBUG(
                        #{
                            what => final_size_error,
                            stream_id => StreamId,
                            existing => ExistingFinalSize,
                            end_offset => EndOffset,
                            fin => Fin
                        },
                        ?QUIC_LOG_META
                    ),
                    close_with_transport_error(
                        ?QUIC_FINAL_SIZE_ERROR, <<"stream data past its final size">>, State
                    );
                false ->
                    %% Track FIN position if received
                    FinalSize =
                        case Fin of
                            true -> EndOffset;
                            false -> ExistingFinalSize
                        end,

                    %% Fast path: in-order delivery with empty buffer
                    %% Avoids the buffer insert and extract_contiguous_data for common case
                    {DeliverData, NewRecvOffset, NewBuffer, DeliverFin, BufferedDelta} =
                        case Offset =:= CurrentOffset andalso gb_trees:is_empty(RecvBuffer) of
                            true ->
                                %% In-order with empty buffer: deliver directly.
                                %% A FIN already delivered is not delivered again.
                                {Data, EndOffset, RecvBuffer,
                                    Fin andalso not Stream#stream_state.recv_fin, 0};
                            false ->
                                %% Out-of-order or buffer has data: use buffer path
                                {UpdatedBuffer, Added} =
                                    quic_reassembly:keep_longest_chunk(Offset, Data, RecvBuffer),
                                {ExtractedData, ExtractedOffset, ExtractedBuffer, Removed} =
                                    quic_reassembly:extract_contiguous_data(
                                        UpdatedBuffer, CurrentOffset
                                    ),
                                ExtractedFin =
                                    not Stream#stream_state.recv_fin andalso
                                        FinalSize =/= undefined andalso
                                        ExtractedOffset >= FinalSize,
                                EntryDelta =
                                    gb_trees:size(ExtractedBuffer) - gb_trees:size(RecvBuffer),
                                {ExtractedData, ExtractedOffset, ExtractedBuffer, ExtractedFin,
                                    Added - Removed + EntryDelta * ?REASSEMBLY_ENTRY_BYTES}
                        end,

                    %% Deliver contiguous data to owner
                    %% RFC 9000: Also deliver FIN-only notification when no data but FIN received
                    PendDeliver1 =
                        case {DeliverData, DeliverFin} of
                            {<<>>, false} ->
                                %% No contiguous data to deliver yet
                                State#state.pend_deliver;
                            _ ->
                                deliver_stream_data(StreamId, DeliverData, DeliverFin, State)
                        end,

                    NewStream0 = Stream#stream_state{
                        recv_offset = NewRecvOffset,
                        recv_fin = Stream#stream_state.recv_fin orelse DeliverFin,
                        recv_buffer = NewBuffer,
                        recv_buffered = Stream#stream_state.recv_buffered + BufferedDelta,
                        recv_highest = ahead_of(
                            max(Highest, EndOffset), NewRecvOffset, Stream#stream_state.recv_highest
                        ),
                        final_size = FinalSize,
                        recv_done =
                            (DeliverFin andalso gb_trees:is_empty(NewBuffer)) orelse
                                recv_reset_at_met(Stream, NewRecvOffset) orelse
                                Stream#stream_state.recv_done
                    },

                    NewDataReceivedVal = DataReceived + NewBytes,

                    %% Update receive buffer bytes tracking from the buffer
                    %% itself. The new-minus-delivered estimate drifts upward
                    %% once retransmissions overlap, because the overlapping
                    %% bytes count as new but are never delivered twice, and
                    %% that drift would eventually trip the cap on a stream
                    %% holding nothing.
                    NewRecvBufferBytes = max(0, RecvBufferBytes + BufferedDelta),

                    {NewStream, State0} = release_done_recv_buffer(
                        NewStream0, State#state{recv_buffer_bytes = NewRecvBufferBytes}
                    ),
                    State1 = State0#state{
                        streams = maps:put(StreamId, NewStream, Streams),
                        data_received = NewDataReceivedVal,
                        pend_deliver = PendDeliver1
                    },
                    %% The stream is reclaimed at the end of this clause (after the
                    %% MAX_STREAM_DATA / MAX_DATA updates, which re-put the stream),
                    %% so a terminal stream is not re-inserted after removal.

                    State2 =
                        case NewStream#stream_state.recv_flow of
                            auto -> auto_stream_grant(StreamId, State1);
                            manual -> manual_stream_grant(StreamId, State1)
                        end,

                    %% Check if we need to send MAX_DATA for connection-level flow
                    %% control. Trigger on remaining headroom (limit - received),
                    %% like the per-stream update above: comparing cumulative
                    %% received bytes against the absolute limit becomes
                    %% permanently true once total received exceeds one window,
                    %% spraying an ack-eliciting MAX_DATA on every packet.
                    State3 = conn_grant(State2),

                    %% ACK is sent at packet level by maybe_send_ack.
                    %% Reclaim last: if both directions are now terminal, drop the
                    %% stream from the map (RFC 9000 §4.6 / memory reclamation).
                    maybe_reclaim_stream(StreamId, State3)
                % end of FinalSizeError case
            end
    end.

%% MAX_STREAM_DATA for an `auto' stream once the sender's headroom (limit
%% - delivered) drops below half the window. Comparing the absolute limit
%% instead deadlocks once it reaches the window. A stream whose final size
%% is known can never use more credit (RFC 9000 Section 19.10), so it gets
%% none.
auto_stream_grant(StreamId, #state{streams = Streams} = State) ->
    case Streams of
        #{
            StreamId := #stream_state{
                recv_flow = auto,
                final_size = undefined,
                recv_offset = Offset,
                recv_max_data = RecvMaxData
            } = Stream
        } when RecvMaxData - Offset < (State#state.cfg)#conn_cfg.fc_max_receive_window div 2 ->
            case credit_allowed(State) of
                {true, State1} ->
                    send_auto_stream_credit(StreamId, Stream, State1);
                {false, #state{credit_withheld = Withheld} = State1} ->
                    State1#state{credit_withheld = sets:add_element(StreamId, Withheld)}
            end;
        _ ->
            State
    end.

send_auto_stream_credit(
    StreamId,
    #stream_state{recv_offset = Offset, recv_max_data = RecvMaxData} = Stream,
    #state{streams = Streams} = State
) ->
    Now = erlang:monotonic_time(millisecond),
    SmoothedRTT = quic_rtt:smoothed(quic_loss:rtt(State#state.loss_state)),
    MaxWindow = (State#state.cfg)#conn_cfg.fc_max_receive_window,
    %% Check if consumption is fast (< 4*RTT since last update)
    FastConsumption =
        case State#state.fc_last_stream_update of
            undefined -> true;
            Last -> (Now - Last) < (SmoothedRTT * ?AUTO_TUNE_RTT_FACTOR)
        end,
    %% Slide the window forward relative to the delivered offset, capped
    %% at MaxWindow, so the sender never stalls at a fixed limit.
    NewMaxStreamData =
        case FastConsumption of
            true -> Offset + min(RecvMaxData * 2, MaxWindow);
            false -> Offset + min(RecvMaxData + ?DEFAULT_INITIAL_MAX_STREAM_DATA, MaxWindow)
        end,
    %% Cache the granted window size (not the absolute limit) for the
    %% connection-window multiplier in conn_grant/1.
    NewCachedMax = max(NewMaxStreamData - Offset, State#state.fc_max_stream_recv_window),
    State1 = State#state{
        streams = Streams#{StreamId => Stream#stream_state{recv_max_data = NewMaxStreamData}},
        fc_last_stream_update = Now,
        fc_max_stream_recv_window = NewCachedMax
    },
    send_frame({max_stream_data, StreamId, NewMaxStreamData}, State1).

%% Credit waits while the owner is behind on its mailbox: what the peer
%% sends next would only pile up there. A timer re-checks. It also waits
%% while the owner holds it (release_credit/1).
credit_allowed(#state{credit_hold = Hold} = State) when Hold =/= undefined ->
    {false, State};
credit_allowed(#state{credit_timer = Ref} = State) when Ref =/= undefined ->
    {false, State};
credit_allowed(State) ->
    case owner_behind(State) of
        true -> {false, arm_credit_retry(State)};
        false -> {true, State}
    end.

arm_credit_retry(#state{credit_timer = undefined} = State) ->
    Ref = erlang:start_timer(?CREDIT_RETRY_MS, self(), credit_retry),
    State#state{credit_timer = Ref};
arm_credit_retry(State) ->
    State.

%% The owner is behind when its mailbox holds more than max_owner_queue
%% messages.
owner_behind(#state{owner = Owner, cfg = #conn_cfg{max_owner_queue = Max}}) ->
    mailbox_over(Owner, Max).

%% @private Shared with quic_h3_connection, for the owner behind it.
-spec mailbox_over(pid(), pos_integer() | infinity) -> boolean().
mailbox_over(_Pid, infinity) ->
    false;
mailbox_over(Pid, Max) when node(Pid) =:= node() ->
    case erlang:process_info(Pid, message_queue_len) of
        {message_queue_len, Len} -> Len > Max;
        undefined -> false
    end;
mailbox_over(_Pid, _Max) ->
    false.

%% Grant what was withheld, or wait another round if the owner is still
%% behind.
release_withheld_credit(#state{credit_withheld = Withheld} = State) ->
    State1 = sets:fold(
        fun auto_stream_grant/2,
        State#state{credit_withheld = sets:new([{version, 2}])},
        Withheld
    ),
    %% Streams last: they can wait for the application alone.
    State2 = conn_grant(State1),
    streams_grant(uni, streams_grant(bidi, State2)).

%% MAX_DATA when the connection's headroom (limit - received) falls under
%% half the window. The new limit is anchored on what readers have taken:
%% bytes a manual stream has delivered but not had consumed do not earn
%% connection credit. Never sent unless it raises the limit.
conn_grant(#state{max_data_local = MaxDataLocal, data_received = Received} = State) ->
    MaxWindow = (State#state.cfg)#conn_cfg.fc_max_receive_window,
    case max(0, MaxDataLocal - Received) < MaxWindow div 2 of
        true ->
            case credit_allowed(State) of
                {true, State0} -> send_conn_credit(State0);
                {false, State0} -> State0
            end;
        false ->
            State
    end.

send_conn_credit(#state{max_data_local = MaxDataLocal, data_received = Received} = State) ->
    MaxWindow = (State#state.cfg)#conn_cfg.fc_max_receive_window,
    {Unconsumed, State1} = manual_unconsumed(State),
    Anchor = Received - Unconsumed,
    Now = erlang:monotonic_time(millisecond),
    SmoothedRTT = quic_rtt:smoothed(quic_loss:rtt(State1#state.loss_state)),
    %% Check if consumption is fast (< 4*RTT since last update)
    FastConsumption =
        case State1#state.fc_last_conn_update of
            undefined -> true;
            Last -> (Now - Last) < (SmoothedRTT * ?AUTO_TUNE_RTT_FACTOR)
        end,
    %% Calculate new window based on RTT-aware growth.
    BaseNewMaxData = next_conn_max_data(
        Anchor, MaxDataLocal, MaxWindow, ?DEFAULT_INITIAL_MAX_DATA, FastConsumption
    ),
    %% Ensure connection window >= 1.5x largest stream window.
    %% MaxStreamWindow is a window size; anchor it to compare limits.
    MaxStreamWindow = get_max_stream_recv_window(State1),
    MinConnWindow =
        Anchor + trunc(MaxStreamWindow * ?CONNECTION_FLOW_CONTROL_MULTIPLIER),
    case max(BaseNewMaxData, MinConnWindow) of
        NewMaxData when NewMaxData > MaxDataLocal ->
            State2 = send_frame({max_data, NewMaxData}, State1),
            State2#state{max_data_local = NewMaxData, fc_last_conn_update = Now};
        _ ->
            State1
    end.

%% The connection window to advertise, and the one to grant when a hold
%% ends (release_credit/1).
held_window(Opts) ->
    MaxData = maps:get(max_data, Opts, ?DEFAULT_INITIAL_MAX_DATA),
    case maps:get(hold_credit, Opts, undefined) of
        undefined -> {MaxData, undefined};
        Held -> {min(Held, MaxData), MaxData}
    end.

%% What a client's receiver queue is sized from: under a hold, the window
%% the release will grant.
recv_queue_window(#state{credit_hold = undefined, max_data_local = MaxData}) -> MaxData;
recv_queue_window(#state{credit_hold = MaxData}) -> MaxData.

raise_max_data(MaxData, #state{max_data_local = Local} = State) when MaxData > Local ->
    send_frame({max_data, MaxData}, State#state{max_data_local = MaxData});
raise_max_data(_MaxData, State) ->
    State.

%% Bytes manual streams have delivered but not had consumed, dropping ids
%% whose stream is gone.
manual_unconsumed(#state{manual_recv_streams = Manual, streams = Streams} = State) ->
    case sets:is_empty(Manual) of
        true ->
            {0, State};
        false ->
            {Sum, Live} = sets:fold(
                fun(Id, {Acc, Keep}) ->
                    case Streams of
                        #{Id := #stream_state{recv_flow = manual} = S} ->
                            Owed = S#stream_state.recv_offset - S#stream_state.recv_consumed,
                            {Acc + max(0, Owed), sets:add_element(Id, Keep)};
                        _ ->
                            {Acc, Keep}
                    end
                end,
                {0, sets:new([{version, 2}])},
                Manual
            ),
            {Sum, State#state{manual_recv_streams = Live}}
    end.

%% A manual stream's window: its configured initial limit, capped at the
%% largest window this connection grants. Not auto-tuned.
manual_window(StreamId, #state{cfg = #conn_cfg{role = Role}} = State) ->
    Kind =
        case stream_locally_initiated(StreamId, Role) of
            true -> bidi_local_initiated;
            false -> peer_stream_kind(StreamId)
        end,
    min(get_local_recv_limit(Kind, State), (State#state.cfg)#conn_cfg.fc_max_receive_window).

%% MAX_STREAM_DATA for a manual stream: one window past what the reader
%% consumed, sent once that is at least half a window beyond the current
%% limit, or at once when the peer has used up the current one.
manual_stream_grant(StreamId, #state{streams = Streams} = State) ->
    case Streams of
        #{
            StreamId := #stream_state{
                recv_flow = manual,
                recv_consumed = Consumed,
                recv_max_data = Max,
                final_size = undefined
            } = Stream
        } ->
            Window = manual_window(StreamId, State),
            NewMax = Consumed + Window,
            case NewMax - Max >= max(1, Window div 2) of
                true ->
                    State1 = State#state{
                        streams = Streams#{StreamId => Stream#stream_state{recv_max_data = NewMax}}
                    },
                    send_frame({max_stream_data, StreamId, NewMax}, State1);
                false ->
                    State
            end;
        _ ->
            State
    end.

%% Switch a stream between delivery-driven and reader-driven credit. Frames
%% only go out once the connection is up; before that the mode is recorded
%% and the first grant happens on the receive path.
set_recv_flow(StreamId, Mode, StateName, #state{streams = Streams} = State) ->
    case {Streams, Mode} of
        {#{StreamId := Stream}, {manual, Consumed}} ->
            Stream1 = Stream#stream_state{
                recv_flow = manual,
                recv_consumed = min(Consumed, Stream#stream_state.recv_offset)
            },
            State1 = State#state{
                streams = Streams#{StreamId => Stream1},
                manual_recv_streams = sets:add_element(
                    StreamId, State#state.manual_recv_streams
                )
            },
            grant_when_connected(StreamId, StateName, State1);
        {#{StreamId := Stream}, auto} ->
            Stream1 = Stream#stream_state{recv_flow = auto},
            State1 = State#state{
                streams = Streams#{StreamId => Stream1},
                manual_recv_streams = sets:del_element(
                    StreamId, State#state.manual_recv_streams
                )
            },
            %% A peer blocked on the manual window sends nothing more, so
            %% nothing on the receive path would release it.
            case StateName of
                connected -> conn_grant(auto_stream_release(StreamId, State1));
                _ -> State1
            end;
        _ ->
            State
    end.

recv_consumed(StreamId, Offset, StateName, #state{streams = Streams} = State) ->
    case Streams of
        #{StreamId := #stream_state{recv_flow = manual, recv_consumed = Old} = Stream} ->
            Consumed = max(Old, min(Offset, Stream#stream_state.recv_offset)),
            State1 = State#state{
                streams = Streams#{StreamId => Stream#stream_state{recv_consumed = Consumed}}
            },
            grant_when_connected(StreamId, StateName, State1);
        _ ->
            State
    end.

grant_when_connected(StreamId, connected, State) ->
    conn_grant(manual_stream_grant(StreamId, State));
grant_when_connected(_StreamId, _StateName, State) ->
    State.

%% One window past what was delivered, for a stream leaving manual mode.
auto_stream_release(StreamId, #state{streams = Streams} = State) ->
    case Streams of
        #{
            StreamId := #stream_state{
                recv_offset = Offset, recv_max_data = Max, final_size = undefined
            } = Stream
        } ->
            case Offset + manual_window(StreamId, State) of
                NewMax when NewMax > Max ->
                    State1 = State#state{
                        streams = Streams#{StreamId => Stream#stream_state{recv_max_data = NewMax}}
                    },
                    send_frame({max_stream_data, StreamId, NewMax}, State1);
                _ ->
                    State
            end;
        _ ->
            State
    end.

flush_after_grant(connected, State) ->
    flush_event(State, event);
flush_after_grant(_StateName, State) ->
    State.

%% Get the maximum stream receive window across all streams.
%% Used to ensure connection window >= 1.5x largest stream window.
%% Uses cached value to avoid O(n) scan on every call.
get_max_stream_recv_window(#state{fc_max_stream_recv_window = CachedMax}) ->
    CachedMax.

%%====================================================================
%% Socket I/O
%%
%% What follows this banner was one undifferentiated "Helpers" region;
%% it is four subjects, each with its own banner below.
%%====================================================================

%% Send a packet via quic_socket (with batching) or gen_udp fallback.
%% For client connections with socket_state, uses quic_socket batching.
%% For server connections (shared socket), sends directly via gen_udp.
%%
%% Returns `{ok, SocketState}' where `SocketState' is the updated
%% `#socket_state{}' to replace `State#state.socket_state' (or
%% `undefined' to leave the state unchanged). Callers thread the
%% returned state into their subsequent `#state{}' record update.
-spec do_socket_send(iodata(), #state{}) ->
    {ok, undefined | quic_socket:socket_state()}
    | {error, term()}
    | {error, term(), undefined | quic_socket:socket_state()}.
do_socket_send(Packet, #state{socket_state = undefined, socket = Socket, remote_addr = {IP, Port}}) ->
    case gen_udp:send(Socket, IP, Port, Packet) of
        ok -> {ok, undefined};
        {error, _} = Err -> Err
    end;
do_socket_send(Packet, #state{socket_state = SocketState, remote_addr = {IP, Port}}) ->
    quic_socket:send(SocketState, IP, Port, Packet).

%% Wrapper used by the fire-and-forget senders (Initial / Handshake /
%% 0-RTT). Returns the socket_state to carry forward: the new one on
%% successful batching, or the existing one unchanged when the send
%% went through the raw gen_udp path or failed.
send_and_take_socket_state(Packet, State) ->
    case do_socket_send(Packet, State) of
        {ok, undefined} -> State#state.socket_state;
        {ok, NewSocketState} -> NewSocketState;
        {error, _, NewSocketState} -> NewSocketState;
        {error, _} -> State#state.socket_state
    end.

%% Send a packet to an explicit address (not `remote_addr'). Used by
%% path-validation frames (PATH_CHALLENGE / PATH_RESPONSE). Dispatches
%% on the socket backend so it works whether the client is on the
%% gen_udp path (raw `gen_udp:send/4') or the opt-in socket path
%% (`socket:sendmsg/2' via `quic_socket:send_immediate/4').
%% A path on another socket than the current one is written to directly.
send_packet_via(Via, IP, Port, Packet, State) ->
    case current_via(State) of
        Via -> send_packet_to_addr(IP, Port, Packet, State);
        _ -> gen_udp:send(via_socket(Via, State), IP, Port, Packet)
    end.

via_socket(undefined, #state{mig = #mig{main_sock = {Socket, _}}}) -> Socket;
via_socket(Socket, _State) -> Socket.

send_packet_to_addr(IP, Port, Packet, #state{socket_state = SocketState}) when
    SocketState =/= undefined
->
    case quic_socket:send_immediate(SocketState, IP, Port, Packet) of
        {ok, _} -> ok;
        {error, _} = Err -> Err
    end;
send_packet_to_addr(IP, Port, Packet, #state{socket = Socket}) ->
    gen_udp:send(Socket, IP, Port, Packet).

%% Re-arm active-N on the client socket. No-op on the `socket' backend
%% which delivers messages via the dedicated receiver process — see
%% `quic_socket:start_client_receiver/2'.
client_rearm_active(#state{cfg = #conn_cfg{client_socket_backend = socket}}, _N) ->
    ok;
client_rearm_active(#state{cfg = #conn_cfg{client_socket_backend = adapter}}, _N) ->
    %% Adapter callers manage their own delivery; there is no UDP
    %% socket whose active counter we could rearm.
    ok;
client_rearm_active(#state{socket = Socket}, N) ->
    inet:setopts(Socket, [{active, N}]).

%% Close the client's raw socket + receiver process on `terminate/3'.
%% `quic_socket:close(SocketState)' in the caller already closed the
%% OTP socket on the socket-backend path; here we only stop the
%% dedicated receiver. For gen_udp we still need to close the raw
%% `gen_udp:socket()' — nothing else owns it.
close_client_socket(#state{
    client_receiver = Receiver, cfg = #conn_cfg{client_socket_backend = socket}
}) ->
    quic_socket:stop_client_receiver(Receiver);
close_client_socket(#state{
    socket_state = SocketState, cfg = #conn_cfg{client_socket_backend = adapter}
}) ->
    case SocketState of
        undefined -> ok;
        _ -> quic_socket:close(SocketState)
    end;
close_client_socket(#state{socket = undefined}) ->
    ok;
close_client_socket(#state{socket = Socket}) ->
    try gen_udp:close(Socket) of
        _ -> ok
    catch
        _:_ -> ok
    end.

%% Close a raw client socket handle (no `#state{}' available yet) based
%% on the `socket_backend' option. Used on init-failure rollback.
close_raw_client_socket(Opts, Socket) ->
    case maps:get(socket_backend, Opts, gen_udp) of
        socket ->
            try socket:close(Socket) of
                _ -> ok
            catch
                _:_ -> ok
            end;
        adapter ->
            %% Adapter holds its own callbacks; nothing native to close.
            ok;
        _ ->
            try gen_udp:close(Socket) of
                _ -> ok
            catch
                _:_ -> ok
            end
    end.

%% Flush any batched packets (call before timers or idle periods),
%% the open coalesced datagram first.
flush_socket_batch(State0) ->
    #state{socket_state = SocketState} = State = flush_long_datagram(State0),
    case flushed_socket_state(SocketState) of
        %% Empty batch: the socket state is returned as is.
        SocketState -> State;
        NewSocketState -> State#state{socket_state = NewSocketState}
    end.

%% A receive pass only counts ack-eliciting packets; an ACK still owed at
%% its end gets the max_ack_delay timer here.
pass_ack_timer(#state{ack_elicited_count = 0, ack_timer = Timer}) -> Timer;
pass_ack_timer(#state{ack_timer = Timer} = State) -> ensure_ack_timer(Timer, State).

flushed_socket_state(undefined) ->
    undefined;
flushed_socket_state(SocketState) ->
    case quic_socket:flush(SocketState) of
        {ok, NewSocketState} -> NewSocketState;
        {error, _, ClearedSocketState} -> ClearedSocketState
    end.

%% End of an event, in one record update: flush the socket batch and the
%% deferred PTO reset (the idle and keep-alive timers are lazy, so the PTO
%% is the only deferred timer); `rearm' forces the PTO reset. After a
%% receive pass (`pass') the per-pass fields are cleared and an ACK still
%% owed gets its timer. Every event that may have drained the send
%% queue ends here, so it is also where a wanted send_ready goes out, and
%% a wanted fins_acked.
flush_event(#state{socket_state = SocketState0, pto_dirty = Dirty0} = State, Scope) ->
    SocketState = flushed_socket_state(SocketState0),
    Dirty = Dirty0 orelse Scope =:= rearm,
    State1 =
        case Dirty orelse Scope =:= pass orelse SocketState =/= SocketState0 of
            false ->
                State;
            true ->
                {Timer, ArmedAt, ScheduledAt, Space, Kind} =
                    case Dirty of
                        true ->
                            pto_plan(State);
                        false ->
                            #state{
                                pto_timer = T,
                                pto_armed_at = A,
                                pto_scheduled_at = D,
                                pto_space = Sp,
                                pto_kind = K
                            } = State,
                            {T, A, D, Sp, K}
                    end,
                {Source, RecvPass, AckTimer} =
                    case Scope of
                        pass ->
                            {undefined, false, pass_ack_timer(State)};
                        _ ->
                            {
                                State#state.current_packet_source,
                                State#state.recv_pass,
                                State#state.ack_timer
                            }
                    end,
                State#state{
                    socket_state = SocketState,
                    pto_timer = Timer,
                    pto_armed_at = ArmedAt,
                    pto_scheduled_at = ScheduledAt,
                    pto_space = Space,
                    pto_kind = Kind,
                    pto_dirty = false,
                    current_packet_source = Source,
                    recv_pass = RecvPass,
                    ack_timer = AckTimer
                }
        end,
    maybe_fins_acked(maybe_send_ready(State1)).

%%====================================================================
%% ACK emission and decimation (RFC 9002 Section 6.2)
%%====================================================================

%% Send ACK if packet contained any ack-eliciting frames.
%%
%% For 1-RTT (`app') traffic the receiver delays ACKs per RFC 9002 §6.2
%% and RFC 9000 §13.2.1: send an ACK after every `?ACK_PACKET_TOLERANCE'
%% ack-eliciting packets, or after `max_ack_delay' ms (whichever comes
%% first). This roughly halves ACK traffic on bulk flows compared to
%% the previous "ACK every packet" policy. Handshake / Initial spaces
%% still ACK immediately (latency-sensitive, short exchange).
%%
%% Datagram-only packets (RFC 9221 §5.2) continue to take the existing
%% delayed-ACK path, which also sits on max_ack_delay.
maybe_send_ack(app, Frames, State) ->
    case quic_ack:contains_ack_eliciting_frames(Frames) of
        true ->
            case should_delay_ack(Frames) of
                true ->
                    %% Datagram-only packets: delay up to max_ack_delay.
                    schedule_delayed_ack(app, State);
                false ->
                    %% Normal stream / control traffic: ACK immediately when
                    %% the last received packet was reordered (RFC 9002 §6.2);
                    %% otherwise count-based decimation + max_ack_delay timer.
                    case State#state.last_recv_trigger of
                        reordered -> send_app_ack(State);
                        sequential -> maybe_decimate_app_ack(State)
                    end
            end;
        false ->
            State
    end;
maybe_send_ack(handshake, Frames, State) ->
    case quic_ack:contains_ack_eliciting_frames(Frames) of
        true -> send_handshake_ack(State);
        false -> State
    end;
maybe_send_ack(
    initial,
    _Frames,
    #state{hs = #hs{initial_ack_sent = Ranges, pn_initial = #pn_space{ack_ranges = Ranges}}} = State
) ->
    State;
maybe_send_ack(initial, Frames, State) ->
    case quic_ack:contains_ack_eliciting_frames(Frames) of
        true -> send_initial_ack(State);
        false -> State
    end;
maybe_send_ack(zero_rtt, Frames, State) ->
    maybe_send_ack(app, Frames, State);
maybe_send_ack(_, _, State) ->
    State.

%% Count-based 1-RTT ACK decimation.
%% When `?ACK_PACKET_TOLERANCE' ack-eliciting packets have been seen
%% since the last emitted ACK, flush immediately. Otherwise increment
%% the counter and arm a max_ack_delay timer (if not already armed).
maybe_decimate_app_ack(#state{recv_pass = true} = State) ->
    %% Inside a receive pass: only count; flush_recv_pass/1 flushes
    %% one ACK for the whole train and flush_event/2 arms the timer for a
    %% remainder.
    State#state{ack_elicited_count = State#state.ack_elicited_count + 1};
maybe_decimate_app_ack(State) ->
    NewCount = State#state.ack_elicited_count + 1,
    case (NewCount >= ack_tolerance(State)) orelse gap_ack_due(State) of
        true ->
            send_app_ack(State);
        false ->
            arm_ack_timer(State#state{ack_elicited_count = NewCount})
    end.

%% End of a connected-state receive pass: flush the accumulated stream
%% delivery, emit the deferred ACK (one per train) if enough
%% ack-eliciting packets accumulated. flush_event/2 then clears the pass
%% flag. Below-tolerance remainders keep their ack_timer. The delivery
%% flushes even when the pass initiated a close: the data arrived
%% before it.
flush_recv_pass(State0) ->
    State = flush_pending_delivery(State0),
    case State of
        #state{ack_elicited_count = Count, close_reason = undefined} when Count > 0 ->
            case (Count >= ack_tolerance(State)) orelse gap_ack_due(State) of
                true -> send_app_ack(State, false);
                false -> State
            end;
        _ ->
            State
    end.

%% A boolean option: true only when set to exactly `true'.
bool_opt(Key, Opts) ->
    case maps:get(Key, Opts, false) of
        true -> true;
        _ -> false
    end.

%%====================================================================
%% Delivery to the owner process
%%====================================================================

%% Hand stream data to the owner. With delivery coalescing on and a
%% receive pass active, consecutive deliveries for the same stream
%% merge into one pending message, flushed at the end of the pass or
%% as soon as another stream delivers (exact arrival order is kept:
%% only adjacent chunks of one stream merge). Otherwise one message
%% per delivery, as before. Returns the new pend_deliver.
deliver_stream_data(StreamId, Data, Fin, #state{pend_deliver = {held, Events}}) ->
    {held, [{stream_data, StreamId, Data, Fin} | Events]};
deliver_stream_data(
    StreamId,
    Data,
    Fin,
    #state{recv_pass = true, cfg = #conn_cfg{delivery_coalescing = true}} = State
) ->
    case State#state.pend_deliver of
        {StreamId, Acc, F} ->
            {StreamId, [Data | Acc], F orelse Fin};
        none ->
            {StreamId, [Data], Fin};
        {OtherId, Acc, F} ->
            State#state.owner ! {quic, self(), {stream_data, OtherId, run_binary(Acc), F}},
            {StreamId, [Data], Fin}
    end;
deliver_stream_data(StreamId, Data, Fin, State) ->
    State#state.owner ! {quic, self(), {stream_data, StreamId, Data, Fin}},
    State#state.pend_deliver.

run_binary([Single]) -> Single;
run_binary(RevChunks) -> iolist_to_binary(lists:reverse(RevChunks)).

flush_pending_delivery(#state{pend_deliver = none} = State) ->
    State;
flush_pending_delivery(#state{pend_deliver = {held, _}} = State) ->
    State;
flush_pending_delivery(#state{pend_deliver = {StreamId, Acc, Fin}, owner = Owner} = State) ->
    Owner ! {quic, self(), {stream_data, StreamId, run_binary(Acc), Fin}},
    State#state{pend_deliver = none}.

%% An event that must not overtake stream data already delivered.
to_owner(Event, #state{pend_deliver = {held, Events}} = State) ->
    State#state{pend_deliver = {held, [Event | Events]}};
to_owner(Event, #state{owner = Owner} = State) ->
    Owner ! {quic, self(), Event},
    State.

%% Option notify_peer_address: packets from another address are read
%% before it is known whether the peer moved there. What they carry waits,
%% so the owner learns the new address first. Held for the packets of one
%% listener message at most.
hold_owner_events(
    RemoteAddr,
    #state{remote_addr = Current, cfg = #conn_cfg{notify_peer_address = true}} = State
) when RemoteAddr =/= Current ->
    (flush_pending_delivery(State))#state{pend_deliver = {held, []}};
hold_owner_events(_RemoteAddr, State) ->
    State.

release_owner_events(#state{pend_deliver = {held, Events}, owner = Owner} = State) ->
    lists:foreach(fun(E) -> Owner ! {quic, self(), E} end, lists:reverse(Events)),
    State#state{pend_deliver = none};
release_owner_events(State) ->
    State.

%% Option notify_peer_address: tell the owner that the peer is no longer
%% at Before. A peer can move with every packet, so an owner behind on its
%% mailbox is told once it has caught up, of the latest address only.
tell_peer_address(_Before, #state{cfg = #conn_cfg{notify_peer_address = false}} = State) ->
    State;
tell_peer_address(
    Before, #state{remote_addr = Before, mig = #mig{untold_addr = undefined}} = State
) ->
    State;
tell_peer_address(Before, #state{remote_addr = Now, mig = Mig} = State) ->
    Known =
        case Mig#mig.untold_addr of
            undefined -> Before;
            Untold -> Untold
        end,
    case Known =/= Now andalso owner_behind(State) of
        true ->
            arm_credit_retry(State#state{mig = Mig#mig{untold_addr = Known}});
        false ->
            _ = [
                State#state.owner ! {quic, self(), {peer_address_changed, Known, Now}}
             || Known =/= Now
            ],
            State#state{mig = Mig#mig{untold_addr = undefined}}
    end.

%% Arm the max_ack_delay timer if not already armed.
%% The delay is our own advertised maximum, not the peer's: `transport_params'
%% holds what the peer sent (RFC 9000 Section 18.2).
arm_ack_timer(#state{ack_timer = Ref} = State) when Ref =/= undefined ->
    State;
arm_ack_timer(#state{ack_timer = undefined} = State) ->
    State#state{ack_timer = ensure_ack_timer(undefined, State)}.

%% The armed ACK timer, arming one if there is none. A start_timer
%% reference is also the timer handle, so cancel_timer/1 stops it and a
%% piggybacked ACK leaves no stale timeout behind.
ensure_ack_timer(undefined, State) ->
    erlang:start_timer(ack_delay_ms(State), self(), send_delayed_ack);
ensure_ack_timer(Ref, _State) ->
    Ref.

%% Our max_ack_delay: the peer's Requested Max Ack Delay once it sent one
%% (draft-ietf-quic-ack-frequency-14 Section 4).
ack_delay_ms(#state{peer_ack_freq = undefined}) -> ?DEFAULT_MAX_ACK_DELAY;
ack_delay_ms(#state{peer_ack_freq = #peer_ack_freq{max_ack_delay = D}}) -> D.

%% Ack-eliciting packets that send an ACK: the option, or Ack-Eliciting
%% Threshold + 1 once the peer sent one (Section 6).
ack_tolerance(#state{peer_ack_freq = undefined, cfg = #conn_cfg{ack_packet_tolerance = T}}) -> T;
ack_tolerance(#state{peer_ack_freq = #peer_ack_freq{tolerance = T}}) -> T.

%% Section 6.2: with a Reordering Threshold above 1, an out-of-order packet
%% sends an ACK only once the peer could declare a packet lost.
recv_trigger(Trigger, _PN, #state{peer_ack_freq = undefined}) ->
    Trigger;
recv_trigger(sequential, _PN, _State) ->
    sequential;
recv_trigger(reordered, _PN, #state{peer_ack_freq = #peer_ack_freq{reordering = 1}}) ->
    reordered;
recv_trigger(reordered, _PN, #state{peer_ack_freq = #peer_ack_freq{reordering = 0}}) ->
    sequential;
recv_trigger(reordered, PN, #state{peer_ack_freq = AF, pn_app = Space}) ->
    #peer_ack_freq{reordering = RT, largest_acked = LA} = AF,
    case (PN =< LA - RT) orelse gap_ack_due(Space, AF) of
        true -> reordered;
        false -> sequential
    end.

%% Section 6.2, first condition, for the packets decimation counts.
gap_ack_due(#state{peer_ack_freq = #peer_ack_freq{reordering = RT} = AF, pn_app = Space}) when
    RT > 1
->
    gap_ack_due(Space, AF);
gap_ack_due(_State) ->
    false.

%% The smallest missing packet the last ACK did not report as missing
%% is Reordering Threshold or more below the largest received.
gap_ack_due(#pn_space{largest_recv = Largest, ack_ranges = Ranges}, AF) when
    is_integer(Largest)
->
    #peer_ack_freq{reordering = RT, largest_acked = LA} = AF,
    case smallest_missing_above(LA - RT, lists:reverse(Ranges)) of
        none -> false;
        Missing -> (Largest - Missing >= RT)
    end;
gap_ack_due(_Space, _AF) ->
    false.

%% Ranges ascending; gaps between them are the missing packets.
smallest_missing_above(Floor, [{_, End}, {Next, _} = R | Rest]) ->
    case (Next - 1 > Floor) of
        true -> max(End + 1, Floor + 1);
        false -> smallest_missing_above(Floor, [R | Rest])
    end;
smallest_missing_above(_Floor, _Ranges) ->
    none.

%% Section 6.2: the Largest Acked the reordering test measures from.
note_ack_sent(
    #state{
        peer_ack_freq = #peer_ack_freq{reordering = RT} = AF,
        pn_app = #pn_space{largest_recv = Largest}
    } = State
) when RT > 1, is_integer(Largest) ->
    State#state{peer_ack_freq = AF#peer_ack_freq{largest_acked = Largest}};
note_ack_sent(State) ->
    State.

%%====================================================================
%% Frame classification for ACK policy
%%====================================================================

%% Per RFC 9221 Section 5.2: Delay ACKs for packets containing only
%% non-retransmittable ack-eliciting frames (like DATAGRAM).
should_delay_ack([{stream, _, _, _, _} | _]) ->
    %% Hot path: a stream frame is ack-eliciting and retransmittable,
    %% so the packet never qualifies for the datagram-only delay.
    false;
should_delay_ack(Frames) ->
    %% Only DATAGRAM frames among the ack-eliciting ones; IMMEDIATE_ACK asks
    %% for the ACK now (draft-ietf-quic-ack-frequency-14 Section 5).
    lists:all(
        fun(F) -> is_datagram_frame(F) orelse not quic_ack:is_ack_eliciting_frame(F) end,
        Frames
    ).

is_datagram_frame({datagram, _}) -> true;
is_datagram_frame({datagram_with_length, _}) -> true;
is_datagram_frame(_) -> false.

%% Schedule a delayed ACK (datagram-only path; RFC 9221 §5.2).
%% Shares the same ack_timer field with the count-based decimation
%% path so both end at the next max_ack_delay fire.
schedule_delayed_ack(app, State) ->
    arm_ack_timer(State).

%% Nothing queued, retransmissions included, is app-limited
%% (draft-ietf-ccwg-bbr-07 Section 4.1.2.4).
note_app_limited(
    #state{send_queue_count = 0, ctrl_queue = {0, _}, cc_state = CC} = State
) ->
    case quic_cc:on_app_limited(CC) of
        CC -> State;
        CC1 -> State#state{cc_state = CC1}
    end;
note_app_limited(State) ->
    State.

%% Acknowledged packets from an earlier path, and a challenge sent to
%% the old one, leave the window as they are and only stop counting as
%% in flight (RFC 9000 Section 9.4).
cc_after_ack(CCState, _AckedBytes, _SentTime, false, _AckedPackets, _Level, _LossState) ->
    CCState;
cc_after_ack(CCState, AckedBytes, SentTime, true, AckedPackets, app, LossState) ->
    case other_path_bytes(LossState, AckedPackets) of
        0 ->
            quic_cc:on_packets_acked(CCState, AckedBytes, SentTime);
        AckedBytes ->
            quic_cc:on_packets_discarded(CCState, AckedBytes);
        Earlier ->
            CC1 = quic_cc:on_packets_discarded(CCState, Earlier),
            quic_cc:on_packets_acked(CC1, AckedBytes - Earlier, SentTime)
    end;
cc_after_ack(CCState, AckedBytes, SentTime, true, _AckedPackets, _Level, _LossState) ->
    quic_cc:on_packets_acked(CCState, AckedBytes, SentTime).

other_path_bytes(LossState, Packets) ->
    quic_loss:earlier_path_bytes(LossState, Packets) +
        lists:sum([
            Sz
         || #sent_packet{size = Sz, in_flight = true, frames = Frames} = P <- Packets,
            lists:keymember(path_challenge, 1, Frames),
            not quic_loss:on_earlier_path(LossState, P)
        ]).

%% A lost PMTU probe leaves the flight without being a congestion signal
%% (RFC 9000 Section 14.4, RFC 8899 Section 3).
cc_after_loss(app, CCState, LostBytes, LargestLostSentTime, Lost, LossState) ->
    case lists:partition(fun is_pmtu_probe/1, Lost) of
        {[], _} ->
            loss_response(app, CCState, LostBytes, LargestLostSentTime, Lost, LossState);
        {Probes, Rest} ->
            ProbeBytes = lists:sum([Sz || #sent_packet{size = Sz} <- Probes]),
            Largest =
                case [TS || #sent_packet{in_flight = true, time_sent = TS} <- Rest] of
                    [] -> undefined;
                    Times -> lists:max(Times)
                end,
            CC = quic_cc:on_packets_discarded(CCState, ProbeBytes),
            loss_response(app, CC, max(0, LostBytes - ProbeBytes), Largest, Rest, LossState)
    end;
cc_after_loss(Space, CCState, LostBytes, LargestLostSentTime, Lost, LossState) ->
    loss_response(Space, CCState, LostBytes, LargestLostSentTime, Lost, LossState).

%% In the application space only a PMTU probe and the challenge to an
%% old path carry PADDING.
is_pmtu_probe(#sent_packet{frames = Frames}) ->
    lists:member(padding, Frames).

%% @doc The congestion-control consequences of declaring packets lost,
%% for both the ACK path and the loss-detection timer: the bytes, the
%% congestion event, then persistent congestion (RFC 9002 Appendix B.8),
%% and whether it was declared.
-spec loss_response(
    quic_loss:space(),
    quic_cc:cc_state(),
    non_neg_integer(),
    non_neg_integer() | undefined,
    [#sent_packet{}],
    quic_loss:loss_state()
) -> {quic_cc:cc_state(), boolean()}.
loss_response(Space, CCState, LostBytes, LargestLostSentTime, LostPackets0, LossState) ->
    %% Losses on an earlier path say nothing about this one (RFC 9000
    %% Section 9.4); they only stop counting as in flight.
    LostPackets = [P || P <- LostPackets0, not quic_loss:on_earlier_path(LossState, P)],
    CC1 = quic_cc:on_packets_lost(CCState, LostBytes),
    CC2 =
        case {LargestLostSentTime, LostPackets} of
            {undefined, _} -> CC1;
            {_, []} -> CC1;
            _ -> quic_cc:on_congestion_event(CC1, LargestLostSentTime)
        end,
    check_persistent_congestion(Space, LostPackets0, LossState, CC2).

%% RFC 9002 Section 7.6.2: the window drops to its minimum.
check_persistent_congestion(Space, LostPackets, LossState, CCState) ->
    case quic_loss:persistent_congestion(Space, LostPackets, LossState) of
        true -> {quic_cc:on_persistent_congestion(CCState), true};
        false -> {CCState, false}
    end.

after_persistent_congestion(true, LossState) -> quic_loss:on_persistent_congestion(LossState);
after_persistent_congestion(false, LossState) -> LossState.

%% Generate a connection ID
%% Uses LB config if available, otherwise random 8 bytes
generate_connection_id() ->
    crypto:strong_rand_bytes(8).

generate_connection_id(undefined) ->
    crypto:strong_rand_bytes(8);
generate_connection_id(#cid_config{} = Config) ->
    quic_lb:generate_cid(Config).

%% Resolve a host to a single {IP, Port}. `Family' (inet | inet6 | any) sets the
%% lookup order; `any' is IPv4-first then IPv6 for backward compatibility.
%% Multi-address Happy Eyeballs lives in quic_happy; this resolves one address.
-spec resolve_address(
    inet:ip_address() | binary() | string(), inet:port_number(), inet | inet6 | any
) ->
    {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
resolve_address(Host, Port, _Family) when is_tuple(Host) ->
    {ok, {Host, Port}};
resolve_address(Host, Port, Family) when is_binary(Host) ->
    resolve_address(binary_to_list(Host), Port, Family);
resolve_address(Host, Port, Family) when is_list(Host) ->
    case quic_cert:host_address(Host) of
        {ok, IP} ->
            {ok, {IP, Port}};
        error when hd(Host) =:= $[ ->
            %% Brackets hold only an IP literal (RFC 3986 Section 3.2.2).
            {error, einval};
        error ->
            case getaddr_family(Host, Family) of
                {ok, IP} -> {ok, {IP, Port}};
                {error, _} = Error -> Error
            end
    end.

%% Family-ordered name resolution. `any' tries IPv4 then IPv6.
getaddr_family(Host, inet) ->
    inet:getaddr(Host, inet);
getaddr_family(Host, inet6) ->
    inet:getaddr(Host, inet6);
getaddr_family(Host, any) ->
    case inet:getaddr(Host, inet) of
        {ok, _} = Ok -> Ok;
        {error, _} -> inet:getaddr(Host, inet6)
    end.

%% Derive initial encryption keys with specific QUIC version
%% Version determines which salt to use (v1 vs v2)
%% RFC 9368: adopt the best mutually acceptable version offered by the
%% client. v1 and v2 are compatible with each other (RFC 9369 §6).
maybe_negotiate_compatible_version(_TP, true, State) ->
    State;
maybe_negotiate_compatible_version(TP, false, State) ->
    case maps:get(version_information, TP, undefined) of
        {_Chosen, Available} when is_list(Available) ->
            Mutual = [
                V
             || V <- (State#state.cfg)#conn_cfg.supported_versions,
                lists:member(V, Available)
            ],
            case Mutual of
                [Best | _] when Best =/= State#state.version ->
                    switch_version(Best, State);
                _ ->
                    State
            end;
        _ ->
            State
    end.

%% Move the connection to another compatible version mid-handshake. The
%% Initial keys are version-specific, so re-derive them from the
%% original DCID for our own sends, keeping the old set so in-flight
%% packets in the previous version still decrypt.
switch_version(NewVersion, State) ->
    ?LOG_DEBUG(
        #{
            what => compatible_version_negotiation,
            from => State#state.version,
            to => NewVersion
        },
        ?QUIC_LOG_META
    ),
    OldVersion = State#state.version,
    NewKeys = derive_initial_keys((State#state.cfg)#conn_cfg.original_dcid, NewVersion),
    State#state{
        version = NewVersion,
        hs = (State#state.hs)#hs{
            initial_keys = NewKeys,
            initial_keys_alt = {OldVersion, (State#state.hs)#hs.initial_keys}
        }
    }.

%% Initial keys matching a received packet's version: through a
%% compatible version switch the peer's first flight is still protected
%% with the pre-switch version's keys.
initial_keys_for_version(V, #state{version = V, hs = #hs{initial_keys = Keys}}) ->
    Keys;
initial_keys_for_version(V, #state{hs = #hs{initial_keys_alt = {V, Keys}}}) ->
    Keys;
initial_keys_for_version(_, #state{hs = #hs{initial_keys = Keys}}) ->
    Keys.

derive_initial_keys(DCID, Version) ->
    {ClientKey, ClientIV, ClientHP} = quic_keys:derive_initial_client(DCID, Version),
    {ServerKey, ServerIV, ServerHP} = quic_keys:derive_initial_server(DCID, Version),
    ClientKeys = #crypto_keys{
        key = ClientKey,
        iv = ClientIV,
        hp = ClientHP,
        cipher = aes_128_gcm
    },
    ServerKeys = #crypto_keys{
        key = ServerKey,
        iv = ServerIV,
        hp = ServerHP,
        cipher = aes_128_gcm
    },
    {ClientKeys, ServerKeys}.

%% Pick the client's CertificateVerify scheme for mTLS: intersect the
%% server's advertised schemes with the client key's schemes, falling
%% back to the key's natural scheme when the server offered none.
client_cert_verify_code(#state{
    cfg = #conn_cfg{client_private_key = Key}, hs = #hs{peer_sig_algs = Offered}
}) ->
    case Offered of
        [] ->
            select_signature_algorithm(Key);
        _ ->
            case select_signature_algorithm(Key, undefined, Offered) of
                error -> select_signature_algorithm(Key);
                Code -> Code
            end
    end.

%% Build a CertificateRequest advertising the server's configured
%% signature schemes (defaults when none set).
build_cert_request(#state{cfg = #conn_cfg{tls_sig_algs = undefined}}) ->
    quic_tls:build_certificate_request(<<>>);
build_cert_request(#state{cfg = #conn_cfg{tls_sig_algs = SigAlgs}}) ->
    quic_tls:build_certificate_request(<<>>, SigAlgs).

%% Select signature algorithm based on private key type (mTLS client
%% path, no negotiation; picks the key's natural scheme).
select_signature_algorithm(PrivateKey) ->
    hd(compatible_sig_schemes_codes(PrivateKey) ++ [?SIG_RSA_PSS_RSAE_SHA256]).

%% CertificateVerify scheme negotiation (RFC 9846 §4.5.2). Intersects
%% the schemes the private key can produce (server preference order,
%% optionally narrowed by `signature_algs') with the peer's offered
%% list. `rsa_pkcs1_*` is never selected for CertificateVerify.
%% Returns the wire code, or `error' when there is no common scheme.
select_signature_algorithm(PrivateKey, ServerSigAlgs, ClientOfferedCodes) ->
    KeyCodes = compatible_sig_schemes_codes(PrivateKey),
    Allowed =
        case ServerSigAlgs of
            undefined -> KeyCodes;
            Atoms -> [C || C <- KeyCodes, lists:member(code_to_sig_alg(C), Atoms)]
        end,
    case [C || C <- Allowed, lists:member(C, ClientOfferedCodes)] of
        [Code | _] -> Code;
        [] -> error
    end.

%% Wire codes the given private key can sign CertificateVerify with,
%% in preference order. Excludes rsa_pkcs1_* (RFC 9846 §4.5.2).
%% Ed25519 decodes to an ECPrivateKey tuple carrying OID 1.3.101.112;
%% match it before the generic EC clauses.
compatible_sig_schemes_codes({'ECPrivateKey', _, _, {namedCurve, {1, 3, 101, 112}}, _, _}) ->
    [?SIG_ED25519];
compatible_sig_schemes_codes(
    {'ECPrivateKey', _, _, {namedCurve, {1, 2, 840, 10045, 3, 1, 7}}, _, _}
) ->
    [?SIG_ECDSA_SECP256R1_SHA256];
compatible_sig_schemes_codes({'ECPrivateKey', _, _, {namedCurve, {1, 3, 132, 0, 34}}, _, _}) ->
    [?SIG_ECDSA_SECP384R1_SHA384];
compatible_sig_schemes_codes({'ECPrivateKey', _, _, _, _, _}) ->
    [?SIG_ECDSA_SECP256R1_SHA256];
compatible_sig_schemes_codes({'RSAPrivateKey', _, _, _, _, _, _, _, _, _, _}) ->
    [?SIG_RSA_PSS_RSAE_SHA256, ?SIG_RSA_PSS_RSAE_SHA384, ?SIG_RSA_PSS_RSAE_SHA512];
compatible_sig_schemes_codes(Key) ->
    case is_ed25519_key(Key) of
        true -> [?SIG_ED25519];
        false -> [?SIG_RSA_PSS_RSAE_SHA256]
    end.

%% Recognise an Ed25519 private key across the OTP representations
%% (tagged tuple, or an ECPrivateKey tuple carrying the Ed25519 OID
%% 1.3.101.112). Tuple form avoids depending on the public_key hrl.
is_ed25519_key({ed_pri, ed25519, _Pub, _Priv}) -> true;
is_ed25519_key({'ECPrivateKey', _, _, {namedCurve, {1, 3, 101, 112}}, _, _}) -> true;
is_ed25519_key(_) -> false.

%% Map a signature-scheme wire code to its atom.
code_to_sig_alg(?SIG_ECDSA_SECP256R1_SHA256) -> ecdsa_secp256r1_sha256;
code_to_sig_alg(?SIG_ECDSA_SECP384R1_SHA384) -> ecdsa_secp384r1_sha384;
code_to_sig_alg(?SIG_RSA_PSS_RSAE_SHA256) -> rsa_pss_rsae_sha256;
code_to_sig_alg(?SIG_RSA_PSS_RSAE_SHA384) -> rsa_pss_rsae_sha384;
code_to_sig_alg(?SIG_RSA_PSS_RSAE_SHA512) -> rsa_pss_rsae_sha512;
code_to_sig_alg(?SIG_ED25519) -> ed25519;
code_to_sig_alg(?SIG_RSA_PKCS1_SHA256) -> rsa_pkcs1_sha256;
code_to_sig_alg(_) -> unknown.

%% Check if we should transition to a new state
check_state_transition(CurrentState, State) ->
    %% First check if connection should be closing (CONNECTION_CLOSE received)
    case State#state.close_reason of
        {peer_closed, _, _, _} ->
            %% Peer sent APPLICATION CONNECTION_CLOSE, transition to draining
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        {peer_closed, _, _, _, _} ->
            %% Peer sent TRANSPORT CONNECTION_CLOSE, transition to draining
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        connection_closed ->
            %% Legacy: Peer sent CONNECTION_CLOSE, transition to draining
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        stateless_reset ->
            %% Received stateless reset, transition to draining
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        {version_negotiation, _} ->
            %% No mutually supported version (RFC 9000 §6.2); give up.
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        {transport, _Code, _Reason} ->
            %% We sent a transport-level CONNECTION_CLOSE; enter draining.
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        {application, _Code, _Reason} ->
            %% We sent an application-level CONNECTION_CLOSE; enter draining.
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        {tls_alert, _} ->
            emit_qlog_state_change(CurrentState, draining, State),
            {next_state, draining, State};
        _ ->
            %% Check for TLS handshake state transitions
            case {CurrentState, (State#state.hs)#hs.tls_state, has_app_keys(State)} of
                {idle, ?TLS_AWAITING_ENCRYPTED_EXT, _} ->
                    %% Got ServerHello, have handshake keys
                    emit_qlog_state_change(idle, handshaking, State),
                    {next_state, handshaking, State};
                {idle, ?TLS_AWAITING_CERT, _} ->
                    emit_qlog_state_change(idle, handshaking, State),
                    {next_state, handshaking, State};
                {idle, ?TLS_AWAITING_CERT_VERIFY, _} ->
                    emit_qlog_state_change(idle, handshaking, State),
                    {next_state, handshaking, State};
                {idle, ?TLS_AWAITING_FINISHED, _} ->
                    emit_qlog_state_change(idle, handshaking, State),
                    {next_state, handshaking, State};
                {idle, ?TLS_HANDSHAKE_COMPLETE, true} ->
                    emit_qlog_state_change(idle, connected, State),
                    {next_state, connected, State};
                {handshaking, ?TLS_HANDSHAKE_COMPLETE, true} ->
                    emit_qlog_state_change(handshaking, connected, State),
                    {next_state, connected, State};
                _ ->
                    {keep_state, State}
            end
    end.

%% Helper to emit qlog connection_state_updated event
emit_qlog_state_change(OldState, NewState, #state{cfg = #conn_cfg{qlog_ctx = Ctx}}) ->
    quic_qlog:connection_state_updated(Ctx, OldState, NewState).

%% Convert close reason to error code for qlog
close_reason_to_code(connection_closed) -> 0;
close_reason_to_code(stateless_reset) -> stateless_reset;
close_reason_to_code(idle_timeout) -> idle_timeout;
close_reason_to_code(normal) -> 0;
close_reason_to_code({app_error, Code, _}) when is_integer(Code) -> Code;
close_reason_to_code({peer_closed, application, Code, _}) when is_integer(Code) -> Code;
close_reason_to_code({peer_closed, transport, Code, _, _}) when is_integer(Code) -> Code;
close_reason_to_code({error, Code}) when is_integer(Code) -> Code;
close_reason_to_code({error, application_error}) -> ?QUIC_APPLICATION_ERROR;
close_reason_to_code({application_error, Code, _}) when is_integer(Code) -> Code;
close_reason_to_code({transport, Code, _}) when is_integer(Code) -> Code;
close_reason_to_code({application, Code, _}) when is_integer(Code) -> Code;
close_reason_to_code(Reason) when is_atom(Reason) -> Reason;
close_reason_to_code(_) -> unknown.

has_app_keys(#state{app_keys = undefined}) -> false;
has_app_keys(_) -> true.

%% Record a received packet number for ACK generation.
%% For the 1-RTT (`app') space we also classify whether the PN is
%% sequential (= largest_recv + 1 or the very first packet) or
%% reordered, and stash that on `last_recv_trigger' so the subsequent
%% `maybe_send_ack(app, ...)' can honour RFC 9002 §6.2's recommendation
%% to ACK reordered packets immediately instead of delaying.
%% Single `monotonic_time/1' sample supplied by the caller covers
%% both `recv_time' (below) and the immediately-following
%% `last_activity' write, saving one BIF call per received packet.
record_received_pn(initial, PN, State, Now) ->
    PNSpace = (State#state.hs)#hs.pn_initial,
    NewPNSpace = quic_ack:update_pn_space_recv(PN, PNSpace, Now),
    State#state{hs = (State#state.hs)#hs{pn_initial = NewPNSpace}};
record_received_pn(handshake, PN, State, Now) ->
    PNSpace = (State#state.hs)#hs.pn_handshake,
    NewPNSpace = quic_ack:update_pn_space_recv(PN, PNSpace, Now),
    State#state{hs = (State#state.hs)#hs{pn_handshake = NewPNSpace}};
record_received_pn(app, PN, State, Now) ->
    PNSpace = State#state.pn_app,
    Trigger = classify_recv_trigger(PN, PNSpace),
    NewPNSpace = quic_ack:update_pn_space_recv(PN, PNSpace, Now),
    State1 = State#state{pn_app = NewPNSpace},
    State1#state{last_recv_trigger = recv_trigger(Trigger, PN, State1)};
record_received_pn(zero_rtt, PN, State, Now) ->
    %% 0-RTT uses the same PN space as 1-RTT (app)
    PNSpace = State#state.pn_app,
    Trigger = classify_recv_trigger(PN, PNSpace),
    NewPNSpace = quic_ack:update_pn_space_recv(PN, PNSpace, Now),
    State1 = State#state{pn_app = NewPNSpace},
    State1#state{last_recv_trigger = recv_trigger(Trigger, PN, State1)};
record_received_pn(_, _PN, State, _Now) ->
    State.

%% Classify a received PN as sequential (monotonic continuation of the
%% largest received) or reordered (gap above, or filling a gap below).
%% Duplicates (PN =:= largest_recv) are treated as reordered so a
%% duplicate in the middle of a flow still forces an immediate ACK;
%% the duplicate itself is filtered elsewhere.
classify_recv_trigger(_PN, #pn_space{largest_recv = undefined}) ->
    sequential;
classify_recv_trigger(PN, #pn_space{largest_recv = L}) when PN =:= L + 1 ->
    sequential;
classify_recv_trigger(_PN, _PNSpace) ->
    reordered.

pn_space(initial, State) -> (State#state.hs)#hs.pn_initial;
pn_space(handshake, State) -> (State#state.hs)#hs.pn_handshake;
pn_space(_, State) -> State#state.pn_app.

%% RFC 9000 Sections 17.2 and 17.3.1: the reserved bits are zero once
%% both protections are removed.
reserved_bits_close(Level, State) ->
    close_with_error(
        level_for_close(Level),
        transport,
        ?QUIC_PROTOCOL_VIOLATION,
        0,
        <<"reserved bits set">>,
        State
    ).

%% RFC 9000 Section 12.3: a packet number already received in this
%% space is discarded once decryption has authenticated it.
drop_duplicate(Opened, PNSpace) when element(1, Opened) =:= ok ->
    case received_before(element(2, Opened), PNSpace) of
        true -> duplicate;
        false -> Opened
    end;
drop_duplicate(Other, _PNSpace) ->
    Other.

%% The same for a 1-RTT packet, and for one that is newer than what the client
%% sent to the preferred address since it moved there: RFC 9000 Section 9.6.2
%% has it dropped at the address the client left, where delayed ones are still
%% taken. Nothing of it is kept, so it is not acknowledged.
drop_unwanted(Opened, State) when element(1, Opened) =:= ok ->
    case at_left_address(State) andalso element(2, Opened) > get_largest_recv(app, State) of
        true -> duplicate;
        false -> drop_duplicate(Opened, State#state.pn_app)
    end;
drop_unwanted(Other, _State) ->
    Other.

%% Whether what is being read came to the address the client connected to,
%% while the server sends from its preferred one.
at_left_address(#state{mig = #mig{main_sock = {_, _}}, current_packet_via = undefined}) -> true;
at_left_address(_State) -> false.

received_before(PN, #pn_space{largest_recv = L}) when L =:= undefined; PN > L ->
    false;
received_before(PN, #pn_space{recv_floor = Floor}) when PN < Floor ->
    true;
received_before(PN, #pn_space{ack_ranges = Ranges}) ->
    lists:any(fun({Start, End}) -> PN >= Start andalso PN =< End end, Ranges).

%% Get largest received PN for a given encryption level
get_largest_recv(initial, State) ->
    ((State#state.hs)#hs.pn_initial)#pn_space.largest_recv;
get_largest_recv(handshake, State) ->
    ((State#state.hs)#hs.pn_handshake)#pn_space.largest_recv;
get_largest_recv(app, State) ->
    (State#state.pn_app)#pn_space.largest_recv;
get_largest_recv(zero_rtt, State) ->
    %% 0-RTT uses the same PN space as 1-RTT (app)
    (State#state.pn_app)#pn_space.largest_recv.

%% Record activity. The idle and keep-alive timers read last_activity at
%% fire time (lazy model), so no timer op is needed per packet.
update_last_activity(State) ->
    update_last_activity(State, erlang:monotonic_time(millisecond)).

%% Now-accepting variant used by the receive hot path. Clears
%% ack_eliciting_since_recv so the next ack-eliciting send restarts the idle
%% timer (RFC 9000 §10.1).
update_last_activity(State, Now) ->
    State#state{last_activity = Now, ack_eliciting_since_recv = false}.

maybe_send_ready(#state{send_ready_wanted = true, send_queue_bytes = Bytes} = State) when
    Bytes < ?MAX_SEND_QUEUE_BYTES div 2
->
    State#state.owner ! {quic, self(), send_ready},
    State#state{send_ready_wanted = false};
maybe_send_ready(State) ->
    State.

maybe_fins_acked(#state{fins_acked_wanted = false} = State) ->
    State;
maybe_fins_acked(#state{streams = Streams, send_waiting = Waiting, owner = Owner} = State) ->
    Unacked = fun(#stream_state{send_fin = Fin, send_done = Done}) -> Fin andalso not Done end,
    case quic_stream_queue:has_fin(Waiting) orelse lists:any(Unacked, maps:values(Streams)) of
        true ->
            State;
        false ->
            Owner ! {quic, self(), fins_acked},
            State#state{fins_acked_wanted = false}
    end.

%% Reclaim a stream once every direction that applies to it is terminal.
%% Removes the #stream_state{} from the connection map, records the id in the
%% reclaimed-range tracker (so a late/retransmitted frame is not mistaken for a
%% new stream, RFC 9000 §2.1), and for a peer-initiated stream extends the
%% MAX_STREAMS credit by one (RFC 9000 §4.6). Runs at most once per stream:
%% later calls miss the map and no-op, so crediting is exactly-once.
maybe_reclaim_stream(StreamId, #state{streams = Streams, cfg = #conn_cfg{role = Role}} = State) ->
    case maps:find(StreamId, Streams) of
        error ->
            State;
        {ok, Stream} ->
            case stream_reclaimable(StreamId, Role, Stream) of
                false ->
                    State;
                true ->
                    cancel_stream_deadline_timer(Stream),
                    State1 = State#state{streams = maps:remove(StreamId, Streams)},
                    State2 = record_reclaimed(StreamId, Role, State1),
                    credit_peer_on_reclaim(StreamId, Role, State2)
            end
    end.

%% A stream may be reclaimed once the direction(s) that apply to it are terminal.
%% A RESET_STREAM_AT obligation folds into send_done/recv_done (set once the
%% reliable bytes are acked / delivered), so it needs no special case here.
stream_reclaimable(StreamId, Role, Stream) ->
    case stream_class(StreamId, Role) of
        {bidi, _} -> Stream#stream_state.send_done andalso Stream#stream_state.recv_done;
        {uni, local} -> Stream#stream_state.send_done;
        {uni, peer} -> Stream#stream_state.recv_done
    end.

%% {Direction, Initiator} from the two low stream-id bits (RFC 9000 §2.1):
%%   bit 0 = initiator (0 client, 1 server), bit 1 = direction (0 bidi, 1 uni).
stream_class(StreamId, Role) ->
    Dir =
        case (StreamId band 2) =/= 0 of
            true -> uni;
            false -> bidi
        end,
    Init =
        case stream_locally_initiated(StreamId, Role) of
            true -> local;
            false -> peer
        end,
    {Dir, Init}.

stream_locally_initiated(StreamId, Role) ->
    Initiator = StreamId band 1,
    case Role of
        client -> Initiator =:= 0;
        server -> Initiator =:= 1
    end.

%% Flow-control limit key for a peer-created stream, by direction.
peer_stream_kind(StreamId) ->
    case (StreamId band 2) =/= 0 of
        true -> uni_peer_initiated;
        false -> bidi_peer_initiated
    end.

%% A stream the peer opened, by whichever frame opened it (RFC 9000
%% Section 3.2).
new_peer_stream(StreamId, State) ->
    Kind = peer_stream_kind(StreamId),
    #stream_state{
        id = StreamId,
        state = open,
        send_offset = 0,
        send_max_data = peer_send_limit(Kind, State),
        send_fin = false,
        send_buffer = [],
        recv_offset = 0,
        recv_max_data = get_local_recv_limit(Kind, State),
        recv_fin = false,
        recv_buffer = gb_trees:empty(),
        recv_flow = peer_recv_flow(State),
        final_size = undefined
    }.

%% RFC 9000 Section 4.1: a held stream earns credit only as its reader consumes.
peer_recv_flow(#state{hold_peer_streams = Hold}) when Hold; is_pid(Hold) -> manual;
peer_recv_flow(_State) -> auto.

peer_send_limit(uni_peer_initiated, _State) -> 0;
peer_send_limit(Kind, State) -> get_peer_stream_limit(Kind, State).

credit_peer_on_reclaim(StreamId, Role, #state{streams_reclaimed = {Bidi, Uni}} = State) ->
    case stream_class(StreamId, Role) of
        {bidi, peer} -> streams_grant(bidi, State#state{streams_reclaimed = {Bidi + 1, Uni}});
        {uni, peer} -> streams_grant(uni, State#state{streams_reclaimed = {Bidi, Uni + 1}});
        _ -> State
    end.

%% MAX_STREAMS once a step of reclaimed streams has piled up, unless the
%% owner is behind; the count waits in streams_reclaimed until it is not.
streams_grant(Dir, State) ->
    #state{streams_reclaimed = {Bidi, Uni}, streams_credit_step = {BidiStep, UniStep}} = State,
    Due =
        case Dir of
            bidi -> Bidi >= BidiStep;
            uni -> Uni >= UniStep
        end,
    case Due andalso streams_credit_allowed(State) of
        false -> State;
        {false, State1} -> State1;
        {true, State1} -> send_streams_credit(Dir, State1)
    end.

%% Without an owner of its own quic_h3 names its caller, the listener or
%% this process. They discard the events, so nothing waits for them.
application(App, #state{cfg = #conn_cfg{listener = Listener}}) when
    App =:= self(); App =:= Listener
->
    true;
application(App, _State) ->
    App.

%% A peer that opens and resets streams costs the application behind
%% quic_h3 a few messages each, which the owner's mailbox does not show.
streams_credit_allowed(#state{hold_peer_streams = App, cfg = Cfg} = State) when is_pid(App) ->
    case mailbox_over(App, Cfg#conn_cfg.max_owner_queue) of
        true -> {false, arm_credit_retry(State)};
        false -> credit_allowed(State)
    end;
streams_credit_allowed(State) ->
    credit_allowed(State).

send_streams_credit(bidi, #state{streams_reclaimed = {Bidi, Uni}} = State) ->
    N = State#state.max_streams_bidi_local + Bidi,
    send_frame({max_streams, bidi, N}, State#state{
        max_streams_bidi_local = N, streams_reclaimed = {0, Uni}
    });
send_streams_credit(uni, #state{streams_reclaimed = {Bidi, Uni}} = State) ->
    N = State#state.max_streams_uni_local + Uni,
    send_frame({max_streams, uni, N}, State#state{
        max_streams_uni_local = N, streams_reclaimed = {Bidi, 0}
    }).

streams_credit_step(Opts) ->
    Bidi = maps:get(max_streams_bidi, Opts, ?DEFAULT_MAX_STREAMS_BIDI),
    Uni = maps:get(max_streams_uni, Opts, ?DEFAULT_MAX_STREAMS_UNI),
    {max(1, Bidi div 2), max(1, Uni div 2)}.

cancel_stream_deadline_timer(#stream_state{deadline_timer = undefined}) ->
    ok;
cancel_stream_deadline_timer(#stream_state{deadline_timer = Timer}) ->
    _ = erlang:cancel_timer(Timer),
    ok.

%% Drop any queued STREAM frames for a stream and adjust the queue counters, so
%% nothing buffered is emitted after a local RESET_STREAM.
purge_stream_send_queue(StreamId, State) ->
    {NewQueue, RemovedBytes, RemovedCount} =
        remove_stream_from_queue(StreamId, State#state.send_queue),
    {WaitingBytes, WaitingCount, Waiting} =
        quic_stream_queue:drop(StreamId, State#state.send_waiting),
    State#state{
        send_queue = NewQueue,
        send_waiting = Waiting,
        send_queue_bytes = max(0, State#state.send_queue_bytes - RemovedBytes - WaitingBytes),
        send_queue_count = max(0, State#state.send_queue_count - RemovedCount - WaitingCount)
    }.

%%====================================================================
%% Reclaimed-stream tracking (RFC 9000 §2.1: stream ids never reused)
%%====================================================================

%% Record a reclaimed stream as a normalised index (StreamId bsr 2) in the
%% per-class disjoint interval list, so a frame for an already-reclaimed stream
%% can be told apart from a genuinely new one without per-stream state.
record_reclaimed(StreamId, Role, State) ->
    {Dir, Init} = stream_class(StreamId, Role),
    Map0 = reclaimed_map(Dir, State),
    Ranges0 = maps:get(Init, Map0, []),
    Ranges1 = quic_interval:add(StreamId bsr 2, Ranges0),
    set_reclaimed_map(Dir, maps:put(Init, Ranges1, Map0), State).

stream_reclaimed(StreamId, Role, State) ->
    {Dir, Init} = stream_class(StreamId, Role),
    quic_interval:member(StreamId bsr 2, maps:get(Init, reclaimed_map(Dir, State), [])).

%% True when a frame's stream is not in the map but was already reclaimed: a
%% late/retransmitted frame that must be ignored rather than recreate the stream
%% (RFC 9000 §2.1: ids are never reused). Used by every open-on-miss handler.
is_reclaimed_frame(StreamId, #state{streams = Streams, cfg = #conn_cfg{role = Role}} = State) ->
    (not is_map_key(StreamId, Streams)) andalso stream_reclaimed(StreamId, Role, State).

reclaimed_map(bidi, State) -> State#state.reclaimed_ranges_bidi;
reclaimed_map(uni, State) -> State#state.reclaimed_ranges_uni.

set_reclaimed_map(bidi, M, State) -> State#state{reclaimed_ranges_bidi = M};
set_reclaimed_map(uni, M, State) -> State#state{reclaimed_ranges_uni = M}.

%% Open a new stream
%% Stream ID patterns: Bit 0=initiator (0=client, 1=server), Bit 1=type (0=bidi, 1=uni)
%% Client bidi=0x00, Server bidi=0x01, Client uni=0x02, Server uni=0x03
%% Option notify_streams_available: an open refused in Dir is remembered
%% until the owner can be told an open there would succeed.
mark_streams_blocked(Dir, #state{cfg = #conn_cfg{notify_streams_available = true}} = State) ->
    Blocked = State#state.streams_blocked,
    State#state{streams_blocked = lists:usort([Dir | Blocked])};
mark_streams_blocked(_Dir, State) ->
    State.

%% Once the peer's limit lets an open in Dir succeed, the owner is told,
%% once per refusal episode: {quic, Conn, {streams_available, Dir}}.
maybe_notify_streams_available(Dir, #state{streams_blocked = Blocked, owner = Owner} = State) ->
    case
        lists:member(Dir, Blocked) andalso State#state.close_reason =:= undefined andalso
            can_open_local_stream(Dir, State)
    of
        true ->
            Owner ! {quic, self(), {streams_available, Dir}},
            State#state{streams_blocked = lists:delete(Dir, Blocked)};
        false ->
            State
    end.

%% Whether the peer's stream limit lets us open one more stream in Dir
%% (RFC 9000 Section 4.6), the check do_open_stream/1 and
%% do_open_unidirectional_stream/1 make.
can_open_local_stream(bidi, #state{max_streams_bidi_remote = Max} = S) ->
    (next_local_stream(bidi, S) - local_stream_pattern(bidi, S)) div 4 < Max;
can_open_local_stream(uni, #state{max_streams_uni_remote = Max} = S) ->
    (next_local_stream(uni, S) - local_stream_pattern(uni, S)) div 4 < Max.

%% The ID of the next stream we open. RFC 9001 Section 4.6.2: a rejection
%% of 0-RTT resets the streams opened in it, so their IDs come first. Any
%% ID skipped would stay open at the server (RFC 9000 Section 2.1).
next_local_stream(Dir, #state{rejected_stream_ids = Rejected} = State) ->
    case [Id || Id <- Rejected, is_unidirectional(Id) =:= (Dir =:= uni)] of
        [Id | _] -> Id;
        [] when Dir =:= bidi -> State#state.next_stream_id_bidi;
        [] -> State#state.next_stream_id_uni
    end.

local_stream_opened(Id, #state{next_stream_id_bidi = Id} = State) ->
    State#state{next_stream_id_bidi = Id + 4};
local_stream_opened(Id, #state{next_stream_id_uni = Id} = State) ->
    State#state{next_stream_id_uni = Id + 4};
local_stream_opened(Id, #state{rejected_stream_ids = Rejected} = State) ->
    State#state{rejected_stream_ids = lists:delete(Id, Rejected)}.

local_stream_pattern(bidi, #state{cfg = #conn_cfg{role = client}}) -> 0;
local_stream_pattern(bidi, #state{cfg = #conn_cfg{role = server}}) -> 1;
local_stream_pattern(uni, #state{cfg = #conn_cfg{role = client}}) -> 2;
local_stream_pattern(uni, #state{cfg = #conn_cfg{role = server}}) -> 3.

do_open_stream(
    #state{
        max_streams_bidi_remote = Max,
        streams = Streams,
        cfg = #conn_cfg{
            role = Role
        }
    } = State
) ->
    NextId = next_local_stream(bidi, State),
    %% RFC 9000 §4.6: Check cumulative stream count against peer's limit.
    LocalPattern =
        case Role of
            % Client-initiated bidi = 0x00
            client -> 0;
            % Server-initiated bidi = 0x01
            server -> 1
        end,
    StreamIndex = (NextId - LocalPattern) div 4,
    if
        StreamIndex >= Max ->
            {error, stream_limit};
        true ->
            %% Get peer's limit for streams WE initiate (bidi_remote from their perspective)
            SendMaxData = get_peer_stream_limit(bidi_local_initiated, State),
            RecvMaxData = get_local_recv_limit(bidi_local_initiated, State),
            ?LOG_DEBUG(
                #{
                    what => stream_created_local_initiated,
                    stream_id => NextId,
                    send_max_data => SendMaxData,
                    recv_max_data => RecvMaxData
                },
                ?QUIC_LOG_META
            ),
            StreamState = #stream_state{
                id = NextId,
                state = open,
                send_offset = 0,
                send_max_data = SendMaxData,
                send_fin = false,
                send_buffer = [],
                recv_offset = 0,
                recv_max_data = RecvMaxData,
                recv_fin = false,
                recv_buffer = gb_trees:empty(),
                final_size = undefined
            },
            NewState = (local_stream_opened(NextId, State))#state{
                streams = maps:put(NextId, StreamState, Streams)
            },
            {ok, NextId, NewState}
    end.

%% Open a new unidirectional stream
do_open_unidirectional_stream(
    #state{
        max_streams_uni_remote = Max,
        streams = Streams,
        cfg = #conn_cfg{
            role = Role
        }
    } = State
) ->
    NextId = next_local_stream(uni, State),
    %% RFC 9000 §4.6: MAX_STREAMS value of N permits opening streams with IDs
    %% less than 4*N + stream_type_offset. Check against NextId (cumulative count
    %% of streams opened) rather than current map size, since completed streams
    %% remain in the map but should not block opening new ones once the peer
    %% has increased the limit via MAX_STREAMS frames.
    LocalPattern =
        case Role of
            % Client-initiated uni = 0x02
            client -> 2;
            % Server-initiated uni = 0x03
            server -> 3
        end,
    StreamIndex = (NextId - LocalPattern) div 4,
    if
        StreamIndex >= Max ->
            {error, stream_limit};
        true ->
            %% Unidirectional streams are send-only for the initiator
            %% Get peer's limit for uni streams we initiate
            SendMaxData = get_peer_stream_limit(uni_local_initiated, State),
            StreamState = #stream_state{
                id = NextId,
                state = open,
                send_offset = 0,
                send_max_data = SendMaxData,
                send_fin = false,
                send_buffer = [],
                recv_offset = 0,
                % We don't receive on our uni streams
                recv_max_data = 0,
                % No incoming data expected
                recv_fin = true,
                recv_buffer = gb_trees:empty(),
                final_size = undefined
            },
            NewState = (local_stream_opened(NextId, State))#state{
                streams = maps:put(NextId, StreamState, Streams)
            },
            {ok, NextId, NewState}
    end.

%% Default max stream data per packet (leave room for headers, frame overhead, AEAD tag)
%% Used when PMTU discovery is disabled or not yet complete
%% 1200 (min MTU for QUIC) - ~100 bytes overhead = 1100 bytes
-define(DEFAULT_MAX_STREAM_DATA_PER_PACKET, 1100).

%% Packet overhead: short header (1 + DCID ~8) + PN (1-4) + frame header (~10) + AEAD tag (16)
-define(STREAM_PACKET_OVERHEAD, 100).

%% @doc Calculate max stream data per packet based on current PMTU.
-spec get_max_stream_data_per_packet(#state{}) -> pos_integer().
get_max_stream_data_per_packet(#state{pmtu_state = undefined}) ->
    ?DEFAULT_MAX_STREAM_DATA_PER_PACKET;
get_max_stream_data_per_packet(#state{pmtu_state = PMTUState}) ->
    MTU = quic_pmtu:current_mtu(PMTUState),
    max(MTU - ?STREAM_PACKET_OVERHEAD, ?DEFAULT_MAX_STREAM_DATA_PER_PACKET).

%% @doc Get the peer's stream data limit for a given stream type.
%% RFC 9000 Section 4.1: Each endpoint independently sets flow control limits.
%% - bidi_local_initiated: Bidi stream we opened, use peer's initial_max_stream_data_bidi_remote
%% - bidi_peer_initiated: Bidi stream peer opened, use peer's initial_max_stream_data_bidi_local
%% - uni_local_initiated: Uni stream we opened, use peer's initial_max_stream_data_uni
get_peer_stream_limit(StreamType, #state{transport_params = TP}) ->
    Result =
        case StreamType of
            bidi_local_initiated ->
                maps:get(
                    peer_max_stream_data_bidi_remote,
                    TP,
                    maps:get(
                        initial_max_stream_data_bidi_remote, TP, ?DEFAULT_INITIAL_MAX_STREAM_DATA
                    )
                );
            bidi_peer_initiated ->
                maps:get(
                    peer_max_stream_data_bidi_local,
                    TP,
                    maps:get(
                        initial_max_stream_data_bidi_local, TP, ?DEFAULT_INITIAL_MAX_STREAM_DATA
                    )
                );
            uni_local_initiated ->
                maps:get(
                    peer_max_stream_data_uni,
                    TP,
                    maps:get(initial_max_stream_data_uni, TP, ?DEFAULT_INITIAL_MAX_STREAM_DATA)
                )
        end,
    ?LOG_DEBUG(
        #{
            what => get_peer_stream_limit,
            stream_type => StreamType,
            result => Result,
            tp_keys => maps:keys(TP)
        },
        ?QUIC_LOG_META
    ),
    Result.

%% Get our local receive limit for a stream (what we advertised to peer).
%% RFC 9000 Section 18.2: initial_max_stream_data_bidi_local covers the
%% streams opened by the endpoint that sends it, bidi_remote those its
%% peer opens.
%% - bidi_local_initiated: Bidi stream we opened, use our max_stream_data_bidi_local
%% - bidi_peer_initiated: Bidi stream peer opened, use our max_stream_data_bidi_remote
%% - uni_peer_initiated: Uni stream peer opened, use our max_stream_data_uni
get_local_recv_limit(StreamType, #state{
    cfg = #conn_cfg{
        max_stream_data_bidi_local = BidiLocal,
        max_stream_data_bidi_remote = BidiRemote,
        max_stream_data_uni = Uni
    }
}) ->
    case StreamType of
        bidi_local_initiated -> BidiLocal;
        bidi_peer_initiated -> BidiRemote;
        uni_peer_initiated -> Uni
    end.

%% @doc Check if stream is locally or peer initiated.
%% RFC 9000 Section 2.1: Stream ID format determines initiator and type.
%% Bit 0: 0=client-initiated, 1=server-initiated
%% Bit 1: 0=bidirectional, 1=unidirectional
is_locally_initiated(StreamId, #state{cfg = #conn_cfg{role = Role}}) ->
    ClientInitiated = (StreamId band 1) =:= 0,
    case Role of
        client -> ClientInitiated;
        server -> not ClientInitiated
    end.

%% @doc Check if stream is unidirectional.
is_unidirectional(StreamId) ->
    (StreamId band 2) =/= 0.

%% @doc RFC 9000 §4.6: a peer-initiated stream whose number is at or
%% beyond the limit we advertised is a STREAM_LIMIT_ERROR. Our own
%% streams are governed by the peer's MAX_STREAMS (checked on send), so
%% they are never flagged here.
exceeds_stream_limit(StreamId, State) ->
    case is_locally_initiated(StreamId, State) of
        true ->
            false;
        false ->
            Limit =
                case is_unidirectional(StreamId) of
                    true -> State#state.max_streams_uni_local;
                    false -> State#state.max_streams_bidi_local
                end,
            (StreamId bsr 2) >= Limit
    end.

stream_limit_close(State) ->
    ?LOG_DEBUG(#{what => stream_limit_exceeded}, ?QUIC_LOG_META),
    close_with_transport_error(
        ?QUIC_STREAM_LIMIT_ERROR, <<"stream limit exceeded">>, State
    ).

%% RFC 9000 Section 4.5: the final size of a reset stream counts against
%% connection flow control, received or not.
%% A RESET_STREAM the size checks let through: the receive side is done.
accept_reset_stream(
    Stream, StreamId, ErrorCode, FinalSize, #state{streams = Streams} = State
) ->
    %% Mark stream as reset, store final size for flow control accounting.
    %% Incoming RESET_STREAM closes our receive side.
    NewStreams = maps:put(
        StreamId,
        Stream#stream_state{
            state = reset,
            final_size = FinalSize,
            recv_done = true,
            recv_buffer = gb_trees:empty(),
            recv_buffered = 0,
            recv_reset_at = zero_if_set(Stream#stream_state.recv_reset_at),
            recv_reset_error = ErrorCode
        },
        Streams
    ),
    %% Data delivered earlier in this receive pass reaches the
    %% owner before the reset notification.
    StateFl0 = flush_pending_delivery(State),
    %% After the peer's RESET_STREAM_AT it is Reliable Size 0, already reported.
    StateFl =
        case Stream#stream_state.recv_reset_error of
            undefined -> notify_stream_reset(StreamId, ErrorCode, FinalSize, StateFl0);
            _ -> StateFl0
        end,
    State1 = account_reset_stream(Stream, FinalSize, StateFl#state{streams = NewStreams}),
    maybe_reclaim_stream(StreamId, State1).

%% After a reset, RESET_STREAM_AT only lowers the reliable size (draft-ietf-quic-reliable-stream-reset-11 Section 5.2).
lower_recv_reset_at(StreamId, ReliableSize, #stream_state{recv_reset_at = R} = Stream, State) when
    is_integer(R), ReliableSize < R
->
    Delivered = (Stream#stream_state.recv_offset >= ReliableSize),
    {Lowered, State1} = release_done_recv_buffer(
        Stream#stream_state{
            recv_reset_at = ReliableSize,
            recv_done = Delivered orelse Stream#stream_state.recv_done
        },
        State
    ),
    maybe_reclaim_stream(StreamId, State1#state{
        streams = maps:put(StreamId, Lowered, State1#state.streams)
    });
lower_recv_reset_at(_StreamId, _ReliableSize, _Stream, State) ->
    State.

%% Chunks left when RESET_STREAM_AT ends the receive side are never delivered.
release_done_recv_buffer(
    #stream_state{recv_done = true, recv_buffered = Buffered} = Stream, State
) when Buffered > 0 ->
    {
        Stream#stream_state{recv_buffer = gb_trees:empty(), recv_buffered = 0},
        State#state{recv_buffer_bytes = max(0, State#state.recv_buffer_bytes - Buffered)}
    };
release_done_recv_buffer(Stream, State) ->
    {Stream, State}.

%% The owner hears of a peer's reset; with stream_reset_final_size it is
%% also told the stream's final size, the bytes the peer counts against
%% flow control whether or not they arrived.
notify_stream_reset(StreamId, ErrorCode, FinalSize, #state{cfg = Cfg} = State) ->
    Event =
        case Cfg#conn_cfg.stream_reset_final_size of
            true -> {stream_reset, StreamId, ErrorCode, FinalSize};
            false -> {stream_reset, StreamId, ErrorCode}
        end,
    to_owner(Event, State).

zero_if_set(undefined) -> undefined;
zero_if_set(_) -> 0.

%% A RESET_STREAM for a stream not seen yet opens it already reset.
reset_unseen_stream(
    StreamId, ErrorCode, FinalSize, #state{owner = Owner, streams = Streams} = State
) ->
    case is_reclaimed_frame(StreamId, State) of
        true ->
            %% Late RESET_STREAM for an already-reclaimed stream; ignore.
            State;
        false ->
            case exceeds_stream_limit(StreamId, State) of
                true ->
                    stream_limit_close(State);
                false ->
                    NewStream = new_peer_stream(StreamId, State),
                    case reset_size_error(NewStream, FinalSize, State) of
                        ok ->
                            Owner ! {quic, self(), {stream_opened, StreamId}},
                            NewStreams = maps:put(
                                StreamId,
                                NewStream#stream_state{
                                    state = reset,
                                    final_size = FinalSize,
                                    recv_done = true,
                                    recv_reset_error = ErrorCode
                                },
                                Streams
                            ),
                            StateFl = notify_stream_reset(
                                StreamId, ErrorCode, FinalSize, flush_pending_delivery(State)
                            ),
                            maybe_reclaim_stream(
                                StreamId,
                                conn_grant(StateFl#state{
                                    streams = NewStreams,
                                    data_received = State#state.data_received + FinalSize
                                })
                            );
                        {Code, Reason} ->
                            close_with_transport_error(Code, Reason, State)
                    end
            end
    end.

%% RFC 9000 Sections 4.1 and 4.5: a final size below the data received is
%% a FINAL_SIZE_ERROR, and one beyond the stream's or the connection's
%% flow control limit a FLOW_CONTROL_ERROR.
reset_size_error(Stream, FinalSize, State) ->
    Highest = highest_received(Stream),
    Below = FinalSize < Highest,
    AboveStream = FinalSize > Stream#stream_state.recv_max_data,
    AboveConn = State#state.data_received + (FinalSize - Highest) > State#state.max_data_local,
    case {Below, AboveStream, AboveConn} of
        {true, _, _} -> {?QUIC_FINAL_SIZE_ERROR, <<"final size below received data">>};
        {_, true, _} -> {?QUIC_FLOW_CONTROL_ERROR, <<"final size above stream limit">>};
        {_, _, true} -> {?QUIC_FLOW_CONTROL_ERROR, <<"final size above connection limit">>};
        _ -> ok
    end.

account_reset_stream(#stream_state{recv_buffered = Buffered} = Stream, FinalSize, State) ->
    conn_grant(State#state{
        data_received =
            State#state.data_received + max(0, FinalSize - highest_received(Stream)),
        recv_buffer_bytes = max(0, State#state.recv_buffer_bytes - Buffered)
    }).

%% Callers move the stream's recv_highest to FinalSize, so the reliable
%% bytes still to come are not counted again.
account_reset_stream_at(Stream, FinalSize, State) ->
    conn_grant(State#state{
        data_received = State#state.data_received + FinalSize - highest_received(Stream)
    }).

%% data_received is the sum of these over all streams.
highest_received(#stream_state{recv_offset = Offset, recv_highest = Highest}) ->
    max(Offset, Highest).

%% Only an offset beyond the delivered data is recorded, so in-order
%% delivery leaves recv_highest as the fast receive paths do.
ahead_of(Highest, RecvOffset, _Old) when Highest > RecvOffset -> Highest;
ahead_of(_Highest, _RecvOffset, Old) -> Old.

%% @doc Validate stream direction for sending.
%% RFC 9000 Section 2.1: Cannot send on peer's unidirectional streams.
can_send_on_stream(StreamId, State) ->
    case is_unidirectional(StreamId) of
        false ->
            %% Bidirectional - can always send
            true;
        true ->
            %% Unidirectional - can only send if we initiated it
            is_locally_initiated(StreamId, State)
    end.

%%====================================================================
%% Send path
%%
%% An application write starts here and ends at the socket. This region
%% previously sat under the reclaimed-stream banner above, which covers
%% only the interval bookkeeping before it.
%%====================================================================

%% Send data on a stream (with fragmentation for large data)
%% Now includes flow control checks at connection and stream level
%%
%% `check' refuses a write that would take the send queue past its ceiling,
%% before any of it is sent, so the caller can retry the same piece.
%% `force' admits it: async writes have no caller to retry.
do_send_data(StreamId, Data, Fin, #state{streams = Streams} = State, Admission) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_fin = true}} ->
            %% Our FIN fixed the final size (RFC 9000 Section 4.5), so
            %% anything written now would lie past it. So did our
            %% RESET_STREAM or RESET_STREAM_AT.
            {error, stream_closed};
        {ok, #stream_state{send_done = true}} ->
            {error, stream_closed};
        {ok, #stream_state{send_reset_at = RS}} when RS =/= undefined ->
            {error, stream_closed};
        {ok, StreamState} ->
            %% Check stream direction (can't send on peer's uni streams)
            case can_send_on_stream(StreamId, State) of
                false ->
                    ?LOG_WARNING(
                        #{what => send_on_peer_uni_stream, stream_id => StreamId}, ?QUIC_LOG_META
                    ),
                    {error, stream_state_error};
                true ->
                    %% Use iolist_size to avoid premature flattening
                    %% Data is only flattened when needed for chunking or frame encoding
                    DataSize = iolist_size(Data),
                    case admit_send(Admission, DataSize, State) of
                        true ->
                            send_admitted_data(
                                StreamId, StreamState, Data, DataSize, Fin, note_app_limited(State)
                            );
                        false ->
                            {error, send_queue_full}
                    end
            end;
        error ->
            {error, unknown_stream}
    end.

admit_send(force, _DataSize, _State) ->
    true;
admit_send(check, DataSize, #state{send_queue_bytes = QueueBytes}) when
    QueueBytes + DataSize =< ?MAX_SEND_QUEUE_BYTES
->
    true;
admit_send(check, DataSize, #state{send_queue_bytes = QueueBytes}) ->
    ?LOG_DEBUG(
        #{
            what => send_queue_full,
            queue_bytes => QueueBytes,
            data_size => DataSize,
            max_bytes => ?MAX_SEND_QUEUE_BYTES
        },
        ?QUIC_LOG_META
    ),
    false.

%% A write goes behind what its stream still has waiting. Sent at once
%% because the window has room for it, a small write, a bare FIN most of
%% all, would overtake the stream's queued data: the peer then holds it out
%% of order, and an early-acked FIN leaves the stream waiting for its
%% reclaim through the whole transfer.
send_admitted_data(StreamId, StreamState, Data, DataSize, Fin, State) ->
    case quic_stream_queue:is_member(StreamId, State#state.send_waiting) of
        true ->
            Offset = StreamState#stream_state.send_offset,
            queue_blocked_send(StreamId, Offset, Data, Fin, DataSize, State);
        false ->
            send_admitted_now(StreamId, StreamState, Data, DataSize, Fin, State)
    end.

send_admitted_now(
    StreamId,
    StreamState,
    Data,
    DataSize,
    Fin,
    #state{max_data_remote = MaxDataRemote, data_sent = DataSent} = State
) ->
    Offset = StreamState#stream_state.send_offset,
    SendMaxData = StreamState#stream_state.send_max_data,

    %% Check connection-level flow control
    ConnectionAllowed = conn_allowance(StreamState, Offset, MaxDataRemote, DataSent),
    %% Check stream-level flow control
    StreamAllowed = SendMaxData - Offset,

    %% Log flow control status for debugging
    ?LOG_DEBUG(
        #{
            what => send_data_flow_check,
            stream_id => StreamId,
            data_size => DataSize,
            offset => Offset,
            send_max_data => SendMaxData,
            stream_allowed => StreamAllowed,
            max_data_remote => MaxDataRemote,
            data_sent => DataSent,
            connection_allowed => ConnectionAllowed
        },
        ?QUIC_LOG_META
    ),

    Allowed = min(ConnectionAllowed, StreamAllowed),
    case {DataSize =< ConnectionAllowed, DataSize =< StreamAllowed} of
        Fits when Fits =/= {true, true}, Allowed > 0 ->
            %% Part of this write fits in the peer's window.
            %% Send that part and queue the rest: queuing the
            %% whole write instead deadlocks the transfer,
            %% because the peer only extends the window as it
            %% consumes data, so sending nothing means nothing
            %% ever arrives to open it.
            Bin = iolist_to_binary(Data),
            <<Head:Allowed/binary, Tail/binary>> = Bin,
            case do_send_data(StreamId, Head, false, State, force) of
                {ok, SentState} ->
                    queue_blocked_send(
                        StreamId,
                        Offset + Allowed,
                        Tail,
                        Fin,
                        byte_size(Tail),
                        SentState
                    );
                Other ->
                    Other
            end;
        {false, _} ->
            %% Connection-level flow control blocked
            %% RFC 9000: Don't queue data beyond flow control limits.
            %% Send DATA_BLOCKED and return error to caller.
            %% Caller should retry after receiving MAX_DATA from peer.
            ?LOG_DEBUG(
                #{
                    what => connection_flow_control_blocked,
                    need => DataSize,
                    allowed => ConnectionAllowed
                },
                ?QUIC_LOG_META
            ),
            %% RFC 9000 Section 19.12: DATA_BLOCKED reports the connection data limit
            BlockedFrame = {data_blocked, MaxDataRemote},
            State1 = send_frame(BlockedFrame, State),
            queue_blocked_send(StreamId, Offset, Data, Fin, DataSize, State1);
        {_, false} ->
            %% Stream-level flow control blocked. Send
            %% STREAM_DATA_BLOCKED and queue; the send queue is
            %% drained when MAX_STREAM_DATA arrives.
            ?LOG_DEBUG(
                #{
                    what => stream_flow_control_blocked,
                    stream_id => StreamId,
                    need => DataSize,
                    allowed => StreamAllowed
                },
                ?QUIC_LOG_META
            ),
            %% RFC 9000 Section 19.13: STREAM_DATA_BLOCKED reports the stream data limit
            BlockedFrame = {stream_data_blocked, StreamId, SendMaxData},
            State1 = send_frame(BlockedFrame, State),
            queue_blocked_send(StreamId, Offset, Data, Fin, DataSize, State1);
        {true, true} ->
            %% Flow control allows sending
            %% Fragment and send data - congestion control may partially
            %% send and queue the remainder
            {NewState, BytesSent} = send_stream_data_fragmented_tracked(
                StreamId, Offset, Data, Fin, State
            ),
            %% Advance send_offset by full DataSize (not just BytesSent),
            %% because any unsent remainder was queued with correct offsets
            %% and subsequent sends must not overlap.
            case maps:find(StreamId, NewState#state.streams) of
                {ok, UpdatedStream} ->
                    SendFin = (Fin andalso BytesSent =:= DataSize),
                    %% send_done is NOT set here: RFC 9000 §3.1
                    %% ends the send side at "Data Recvd", which
                    %% requires the peer's acks. Reclaim (and the
                    %% MAX_STREAMS credit it returns) happens in
                    %% the ack path via settle_fin_ack/2.
                    FinalStream = UpdatedStream#stream_state{
                        send_offset = Offset + DataSize,
                        send_fin = SendFin
                    },
                    FinalState0 = count_sent(StreamId, Offset + BytesSent, NewState#state{
                        streams = maps:put(
                            StreamId, FinalStream, NewState#state.streams
                        )
                    }),
                    %% RFC 9000 §4.6: extend MAX_STREAMS when this
                    %% peer-initiated stream is now fully closed.
                    FinalState = maybe_reclaim_stream(
                        StreamId, FinalState0
                    ),
                    {ok, FinalState};
                error ->
                    {ok, NewState}
            end
    end.

%% Send 0-RTT (early) data on a stream
%% RFC 9001 Section 4.6: 0-RTT data uses the early traffic secret
%%
%% The send calls already queued are taken as one batch and their frames
%% share packets: a client that opens a stream per request would
%% otherwise send each request in a datagram of its own.
zero_rtt_sends(Acc, #state{hs = #hs{early_keys = {EarlyKeys, _}}} = State0) ->
    {RevReplies, RevFrames, State1} =
        lists:foldl(
            fun({From, StreamId, Data, Fin}, {Rs, Fs, S}) ->
                case zero_rtt_frames(StreamId, Data, Fin, S) of
                    {ok, Frames, S1} -> {[{From, ok} | Rs], lists:reverse(Frames, Fs), S1};
                    {error, Reason} -> {[{From, {error, Reason}} | Rs], Fs, S}
                end
            end,
            {[], [], State0},
            drain_send_msgs(Acc, 63)
        ),
    MaxPayload = get_max_stream_data_per_packet(State1),
    State = send_zero_rtt_packets(
        pack_frames(lists:reverse(RevFrames), MaxPayload), EarlyKeys, State1
    ),
    {keep_state, State, [{reply, F, R} || {F, R} <- lists:reverse(RevReplies), F =/= async]}.

%% RFC 9002 Section 7: 0-RTT packets wait for the window like 1-RTT ones.
%% The refused packet and everything behind it are queued, their credit
%% already counted, and go out as 1-RTT once the handshake completes.
send_zero_rtt_packets([], _EarlyKeys, State) ->
    State;
send_zero_rtt_packets([Frames | Rest] = Packets, EarlyKeys, State) ->
    Payload = [quic_frame:encode(F) || F <- Frames],
    case app_admit(iolist_size(Payload), Frames, State) of
        {ok, State1, CCState} ->
            Sent = send_zero_rtt_packet(Payload, Frames, EarlyKeys, State1#state{cc_state = CCState}),
            send_zero_rtt_packets(Rest, EarlyKeys, Sent);
        {blocked, State1} ->
            hold_frames(lists:append(Packets), State1)
    end.

zero_rtt_frames(StreamId, Data, Fin, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, StreamState} ->
            DataBin = iolist_to_binary(Data),
            case fits_early_limits(StreamState, byte_size(DataBin), State) of
                true -> zero_rtt_frames(StreamId, StreamState, DataBin, Fin, State);
                false -> defer_early_write(StreamId, DataBin, Fin, State)
            end;
        error ->
            {error, unknown_stream}
    end.

%% RFC 9000 Section 7.4.1: 0-RTT data stays within the stream and
%% connection limits the server remembered for it.
fits_early_limits(_StreamState, _Size, #state{hs = #hs{early_deferred = true}}) ->
    false;
fits_early_limits(#stream_state{send_offset = Offset, send_max_data = StreamMax}, Size, State) ->
    Offset + Size =< StreamMax andalso
        (State#state.hs)#hs.early_data_sent + Size =< State#state.max_data_remote.

defer_early_write(StreamId, Data, Fin, #state{pending_data = Pending, hs = HS} = State) ->
    case length(Pending) >= ?MAX_PENDING_DATA_ENTRIES of
        true ->
            {error, pending_data_limit};
        false ->
            {ok, [], State#state{
                pending_data = Pending ++ [{StreamId, Data, Fin}],
                hs = HS#hs{early_deferred = true}
            }}
    end.

zero_rtt_frames(StreamId, StreamState, DataBin, Fin, #state{streams = Streams} = State) ->
    Offset = StreamState#stream_state.send_offset,

    %% A write larger than one packet must be split like any
    %% 1-RTT send; a single oversized 0-RTT packet leaves as one
    %% IP-fragmented datagram, which QUIC forbids (RFC 9000 §14).
    MaxChunk = get_max_stream_data_per_packet(State),
    Frames = zero_rtt_chunks(StreamId, Offset, DataBin, Fin, MaxChunk),

    %% Update stream state and track early data sent
    %% send_done waits for the FIN's ACK (settle_fin_ack/2), as on
    %% the 1-RTT path: lost 0-RTT data is retransmitted until then.
    NewStreamState = StreamState#stream_state{
        send_offset = Offset + byte_size(DataBin),
        send_highest = max(StreamState#stream_state.send_highest, Offset + byte_size(DataBin)),
        send_fin = Fin
    },
    EarlyDataSent = (State#state.hs)#hs.early_data_sent + byte_size(DataBin),
    NewZeroRttIds = sets:add_element(
        StreamId, (State#state.hs)#hs.zero_rtt_stream_ids
    ),

    State1 = State#state{
        streams = maps:put(StreamId, NewStreamState, Streams),
        hs = (State#state.hs)#hs{
            early_data_sent = EarlyDataSent,
            zero_rtt_stream_ids = NewZeroRttIds
        }
    },
    %% RFC 9000 §4.6: extend MAX_STREAMS once this stream is fully
    %% closed (covers the rare 0-RTT FIN-from-server case).
    {ok, Frames, maybe_reclaim_stream(StreamId, State1)}.

%% Split a 0-RTT write into per-packet STREAM frames, FIN on the last.
zero_rtt_chunks(StreamId, Offset, Data, Fin, MaxChunk) when byte_size(Data) =< MaxChunk ->
    [{stream, StreamId, Offset, Data, Fin}];
zero_rtt_chunks(StreamId, Offset, Data, Fin, MaxChunk) ->
    <<Chunk:MaxChunk/binary, Rest/binary>> = Data,
    [
        {stream, StreamId, Offset, Chunk, false}
        | zero_rtt_chunks(StreamId, Offset + MaxChunk, Rest, Fin, MaxChunk)
    ].

%% Group frames into packets of at most MaxPayload encoded bytes, in
%% order. A frame larger than that gets a packet of its own.
pack_frames(Frames, MaxPayload) ->
    pack_frames(Frames, MaxPayload, 0, [], []).

pack_frames([], _Max, _Size, [], Packets) ->
    lists:reverse(Packets);
pack_frames([], _Max, _Size, Cur, Packets) ->
    lists:reverse([lists:reverse(Cur) | Packets]);
pack_frames([F | Rest] = Frames, Max, Size, Cur, Packets) ->
    FSize = iolist_size(quic_frame:encode(F)),
    case Cur =/= [] andalso Size + FSize > Max of
        true -> pack_frames(Frames, Max, 0, [], [lists:reverse(Cur) | Packets]);
        false -> pack_frames(Rest, Max, Size + FSize, [F | Cur], Packets)
    end.

%% Send a 0-RTT packet (long header, type 1)
%% RFC 9001 Section 5.3: 0-RTT packets use early traffic keys
send_zero_rtt_packet(Payload, Frames, EarlyKeys, State) ->
    #state{
        dcid = DCID,
        version = Version,
        % 0-RTT uses app PN space
        pn_app = PNSpace,
        cfg = #conn_cfg{
            scid = SCID
        }
    } = State,

    PN = PNSpace#pn_space.next_pn,
    PNLen = send_pn_length(app, PN, State),

    %% Pad payload if needed for header protection sampling
    PaddedPayload = pad_for_header_protection(Payload),

    %% Long header for 0-RTT; the type bits are version-specific
    FirstByte =
        16#C0 bor (quic_packet:type_to_bits(zero_rtt, Version) bsl 4) bor (PNLen - 1),

    %% Build header prefix (includes Length field, but not PN)
    DCIDLen = byte_size(DCID),
    SCIDLen = byte_size(SCID),
    % +16 for AEAD tag
    PayloadLen = iolist_size(PaddedPayload) + 16,
    LengthEncoded = quic_varint:encode(PNLen + PayloadLen),
    HeaderPrefix =
        <<FirstByte, Version:32, DCIDLen, DCID/binary, SCIDLen, SCID/binary, LengthEncoded/binary>>,

    %% Protect packet (encrypt + header protection in single call)
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = EarlyKeys,
    Packet = quic_aead:protect_long_packet(
        Cipher, Key, IV, HP, PN, HeaderPrefix, PaddedPayload
    ),
    NewSocketState = send_and_take_socket_state(Packet, State),

    %% 0-RTT shares the application PN space, so it must be tracked for
    %% loss detection like any 1-RTT packet: a dropped 0-RTT request was
    %% otherwise never retransmitted and the stream hung forever (RFC
    %% 9001 §4.1.1 expects lost 0-RTT data to be resent).
    Now = erlang:monotonic_time(millisecond),
    NewLossState = quic_loss:on_packet_sent(
        app, State#state.loss_state, PN, byte_size(Packet), true, Frames, Now
    ),
    NewCCState = quic_cc:on_packet_sent(State#state.cc_state, byte_size(Packet)),

    %% Update PN space and packet counter
    NewPNSpace = PNSpace#pn_space{next_pn = PN + 1},
    bump_packet_sent(byte_size(Packet), State),
    State#state{
        pn_app = NewPNSpace,
        socket_state = NewSocketState,
        loss_state = NewLossState,
        cc_state = NewCCState,
        pto_dirty = true
    }.

%% Reset local state for all streams that carried 0-RTT data when the
%% server rejected 0-RTT. Drops the affected entries from the per-conn
%% `streams' map and emits a single batched event to the owner so the
%% application protocol (e.g. HTTP/3) can re-issue the affected requests.
%% RFC 9001 §4.6.2. No RESET_STREAM frame is sent on the wire because
%% the server never accepted these streams; both sides discard locally.
%% `data_sent' is left untouched: the 0-RTT send path never added these
%% bytes to it (they are tracked in `early_data_sent'), and the new 1-RTT
%% keys bring a fresh `initial_max_data' from the server's transport
%% parameters. `early_data_sent' is cleared because the abandoned bytes
%% are re-issued on new 1-RTT streams that count against `data_sent'
%% afresh.
-spec reset_zero_rtt_streams([non_neg_integer()], #state{}) -> #state{}.
reset_zero_rtt_streams([], State) ->
    State;
reset_zero_rtt_streams(RejectedIds, #state{streams = Streams, owner = Owner} = State0) ->
    NewStreams = lists:foldl(fun maps:remove/2, Streams, RejectedIds),
    State = lists:foldl(
        fun(Id, S) -> drop_parked(Id, purge_stream_send_queue(Id, S)) end, State0, RejectedIds
    ),
    ?LOG_INFO(
        #{
            what => zero_rtt_rejected,
            rejected_stream_ids => RejectedIds,
            count => length(RejectedIds)
        },
        ?QUIC_LOG_META
    ),
    Owner ! {quic, self(), {early_data_rejected, RejectedIds}},
    State#state{
        streams = NewStreams,
        rejected_stream_ids = lists:sort(RejectedIds),
        hs = (State#state.hs)#hs{
            zero_rtt_stream_ids = sets:new([{version, 2}]),
            early_data_sent = 0
        }
    }.

%% Branch on early_data_accepted at EncryptedExtensions. When 0-RTT was
%% rejected, reset stream state for every stream that carried 0-RTT data
%% (RFC 9001 §4.6.2). When accepted, 0-RTT sending goes on until the
%% 1-RTT keys are installed, and count_early_data/1 settles the
%% connection-level count there.
-spec finalize_zero_rtt_state(#state{}) -> #state{}.
finalize_zero_rtt_state(#state{hs = #hs{early_data_accepted = true}} = State) ->
    State;
finalize_zero_rtt_state(#state{hs = #hs{early_data_accepted = false}} = State) ->
    reject_zero_rtt(State).

%% The server rejected 0-RTT: the early keys have no further use, and
%% nothing more may go out as 0-RTT (RFC 9001 Section 4.6.2). A no-op
%% when none was offered or the rejection was already handled.
reject_zero_rtt(State0) ->
    State = discard_early_keys(discard_zero_rtt_packets(State0)),
    case sets:to_list((State#state.hs)#hs.zero_rtt_stream_ids) of
        [] -> State;
        RejectedIds -> reset_zero_rtt_streams(RejectedIds, State)
    end.

%% RFC 9002 Section 6.4: the recovery state of rejected 0-RTT packets is
%% discarded. Until the handshake completes the client sends nothing
%% else in the application space, so that is all of it.
discard_zero_rtt_packets(#state{loss_state = undefined} = State) ->
    State;
discard_zero_rtt_packets(#state{loss_state = LossState, cc_state = CCState} = State) ->
    {NewLossState, Bytes} = quic_loss:discard_space(app, LossState),
    State#state{
        loss_state = NewLossState,
        cc_state = discard_cc_bytes(CCState, Bytes),
        pto_dirty = true
    }.

%% RFC 9000 Section 17.4: the spin bit is disabled on at least one
%% connection in 16, even where it is allowed.
spin_bit_enabled(Opts) ->
    maps:get(spin_bit, Opts, true) andalso rand:uniform(16) > 1.

%% Build the short-header first byte, folding in the outgoing spin
%% bit (RFC 9000 §17.4) when enabled. Bit layout:
%%   bit 7 = 0        (fixed header form)
%%   bit 6 = 1        (fixed 1-RTT marker)
%%   bit 5 = spin     (RFC 9000 §17.4)
%%   bits 4-3 = reserved (0)
%%   bit 2   = key phase
%%   bits 1-0 = PN length - 1
%% RFC 9000 Section 17.1: the PN length covers twice the distance to
%% the largest packet the peer has acknowledged in the space.
send_pn_length(Space, PN, #state{loss_state = LossState}) ->
    quic_packet:pn_length(PN, quic_loss:peer_largest_acked(LossState, Space)).

short_header_first_byte(KeyPhase, PNLen, #state{
    spin_outgoing = Spin, cfg = #conn_cfg{spin_bit_enabled = true}
}) ->
    16#40 bor (Spin bsl 5) bor (KeyPhase bsl 2) bor (PNLen - 1);
short_header_first_byte(KeyPhase, PNLen, #state{cfg = #conn_cfg{spin_bit_enabled = false}}) ->
    16#40 bor (KeyPhase bsl 2) bor (PNLen - 1).

%% Per-packet receive bookkeeping for the 1-RTT hot path: PN-space
%% update, spin-bit tracking and the activity stamp in one #state{}
%% rebuild. As three separate helpers (record_received_pn +
%% update_spin_from_recv + update_last_activity) each rebuilt the full
%% state record, together ~10% of receive CPU on bulk flows. Same
%% logic as those helpers; the spin part mirrors update_spin_from_recv.
record_app_recv(FirstByte, PN, #state{pn_app = PNSpace} = State, Now) ->
    NewPNSpace = quic_ack:update_pn_space_recv(PN, PNSpace, Now),
    Trigger = recv_trigger(
        classify_recv_trigger(PN, PNSpace), PN, State#state{pn_app = NewPNSpace}
    ),
    {SpinRecv, SpinLargest, SpinOut} =
        case PN > State#state.spin_recv_largest_pn of
            true ->
                R = (FirstByte bsr 5) band 1,
                Out =
                    case (State#state.cfg)#conn_cfg.spin_bit_enabled of
                        false -> State#state.spin_outgoing;
                        true when (State#state.cfg)#conn_cfg.role =:= client -> 1 - R;
                        true -> R
                    end,
                {R, PN, Out};
            false ->
                {State#state.spin_recv, State#state.spin_recv_largest_pn, State#state.spin_outgoing}
        end,
    State#state{
        pn_app = NewPNSpace,
        last_recv_trigger = Trigger,
        spin_recv = SpinRecv,
        spin_recv_largest_pn = SpinLargest,
        spin_outgoing = SpinOut,
        last_activity = Now,
        ack_eliciting_since_recv = false
    }.

%% A 1-RTT packet around its frames: flags, DCID, the longest packet
%% number and the AEAD tag.
short_header_overhead(#state{dcid = Dcid}) ->
    1 + byte_size(Dcid) + 4 + 16.

%% Largest DATAGRAM payload whose packet fits the confirmed path MTU
%% (RFC 8899 Section 3).
datagram_path_budget(State) ->
    datagram_frame_payload(get_current_mtu(State) - short_header_overhead(State)).

%% Largest DATAGRAM payload sendable now, for both send_datagram and
%% datagram_max_size; -1 when none fits.
datagram_budget(#state{max_datagram_frame_size_remote = PeerMax} = State) ->
    min(datagram_frame_payload(PeerMax), datagram_path_budget(State)).

%% Largest payload whose DATAGRAM frame, type and length included, fits
%% in Max bytes (RFC 9221 Section 3); -1 when not even an empty one does.
datagram_frame_payload(Max) when Max < 2 ->
    -1;
datagram_frame_payload(Max) ->
    datagram_frame_payload(Max, 1).

datagram_frame_payload(Max, LenSize) ->
    Payload = Max - 1 - LenSize,
    case quic_varint:encode_len(Payload) =< LenSize of
        true -> Payload;
        false -> datagram_frame_payload(Max, LenSize * 2)
    end.

%% Deliver an inbound DATAGRAM to the owner, or drop it while the owner's
%% mailbox holds more than max_owner_queue messages: DATAGRAMs are
%% unreliable (RFC 9221 Section 5), and nothing else stops a peer from
%% filling that mailbox. Drops show in datagram_stats/1.
deliver_datagram(Data, State) ->
    case owner_behind(State) of
        true ->
            bump(?C_DATAGRAM_RECV_DROPPED, 1, State),
            State;
        false ->
            push_datagram(Data, State)
    end.

%% Also account for it in the recv queue. With no cap (`infinity') this
%% is a plain push; with a finite cap the queue drops its oldest entry.
push_datagram(
    Data,
    #state{
        datagram_recv_queue = Queue,
        cfg = #conn_cfg{
            datagram_recv_queue_len = Cap
        }
    } = State0
) ->
    State = to_owner({datagram, Data}, State0),
    bump(?C_DATAGRAM_RECV_DELIVERED, 1, State),
    case Cap of
        infinity ->
            State;
        Max when is_integer(Max), Max >= 0 ->
            Queue1 =
                case queue:len(Queue) >= Max of
                    true ->
                        bump(?C_DATAGRAM_RECV_DROPPED, 1, State),
                        queue:in(Data, queue_drop_oldest(Queue));
                    false ->
                        queue:in(Data, Queue)
                end,
            State#state{datagram_recv_queue = Queue1}
    end.

queue_drop_oldest(Q) ->
    case queue:out(Q) of
        {{value, _}, Rest} -> Rest;
        {empty, _} -> Q
    end.

%% A client keeps the name it verifies the certificate against, which may
%% be an address; quic_tls leaves that out of SNI.
sent_server_name(#state{hs = #hs{server_name = Name}, cfg = #conn_cfg{role = Role}}) when
    is_binary(Name)
->
    case Role =:= client andalso quic_cert:host_address(Name) of
        {ok, _Address} -> {error, no_server_name};
        _ -> {ok, Name}
    end;
sent_server_name(_State) ->
    {error, no_server_name}.

%% Stats snapshot used by quic:datagram_stats/1.
datagram_stats_snapshot(State) ->
    #{
        delivered => count(?C_DATAGRAM_RECV_DELIVERED, State),
        dropped_recv => count(?C_DATAGRAM_RECV_DROPPED, State),
        sent => count(?C_DATAGRAM_SENT, State),
        dropped_send => count(?C_DATAGRAM_SEND_DROPPED, State)
    }.

%% Send a datagram (RFC 9221)
%% RFC 9221 Section 3: MUST NOT send DATAGRAM frames until the peer advertised
%% max_datagram_frame_size, nor frames (type, length and data) larger than it.
%% RFC 8899 Section 3: the packet must also fit the confirmed path MTU.
do_send_datagram(_Data, #state{max_datagram_frame_size_remote = 0}) ->
    %% Peer didn't advertise datagram support
    {error, datagrams_not_supported};
do_send_datagram(Data, #state{max_datagram_frame_size_remote = PeerMax} = State) ->
    DataBin = iolist_to_binary(Data),
    DataSize = byte_size(DataBin),
    Budget = datagram_budget(State),
    PeerLimit = datagram_frame_payload(PeerMax),
    if
        DataSize =< Budget ->
            Frame = {datagram_with_length, DataBin},
            Payload = quic_frame:encode(Frame),
            case app_admit(byte_size(Payload), [Frame], State) of
                {ok, State1, CCState} ->
                    bump(?C_DATAGRAM_SENT, 1, State1),
                    {ok, send_app_packet_internal(Payload, [Frame], State1, CCState)};
                {blocked, State1} ->
                    %% Unreliable, so dropped rather than held (RFC 9221 Section 5).
                    bump(?C_DATAGRAM_SEND_DROPPED, 1, State1),
                    {error, congestion_limited, State1}
            end;
        DataSize > PeerLimit ->
            {error, datagram_too_large};
        true ->
            {error, datagram_too_large_for_path}
    end.

%% Send stream data in fragments, tracking how many bytes were actually sent
%% Returns {NewState, BytesSent} where BytesSent is the count of bytes actually transmitted
%% (not queued due to congestion)
%%
%% Normalises the payload to binary once at the entry. For binary inputs
%% (the common bulk-send case) this is O(1): iolist_to_binary/1 returns
%% the same refc binary unchanged. For iolist inputs this is one flatten;
%% subsequent chunking reuses the same binary via sub-binary slices and
%% downstream helpers can rely on the binary invariant without re-flattening.
send_stream_data_fragmented_tracked(StreamId, Offset, Data, Fin, State) ->
    send_stream_data_fragmented_tracked(StreamId, Offset, Data, Fin, State, back).

%% Where selects the queue position when a congestion/pacing block forces
%% the unsent remainder back onto the send queue: `back' for fresh sends
%% (their offset is highest, so appending keeps per-stream offset order),
%% `front' when draining the queue (the popped entry's remainder must go
%% back in front of higher-offset entries, or a later flow-control block
%% at the head strands it behind them, leaving a permanent data hole).
send_stream_data_fragmented_tracked(StreamId, Offset, Data, Fin, State, Where) ->
    DataBin =
        case is_binary(Data) of
            true -> Data;
            false -> iolist_to_binary(Data)
        end,
    send_stream_fragments(StreamId, Offset, DataBin, Fin, State, 0, Where).

send_stream_fragments(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Where) when
    is_binary(Data)
->
    %% Calculate max chunk size based on current PMTU
    MaxChunkSize = get_max_stream_data_per_packet(State),
    DataSize = byte_size(Data),

    case DataSize =< MaxChunkSize of
        true ->
            send_stream_single_packet(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Where);
        false ->
            %% Data is already a flat binary; chunk via sub-binary slices.
            send_stream_chunked(
                StreamId, Offset, Data, Fin, State, BytesSentSoFar, MaxChunkSize, Where
            )
    end.

%% @doc Send stream data that fits in a single packet.
%% Data is a binary (normalised by send_stream_data_fragmented_tracked/5).
send_stream_single_packet(StreamId, Offset, Data, Fin, State0, BytesSentSoFar, Where) when
    is_binary(Data)
->
    DataSize = byte_size(Data),
    #state{cc_state = CCState, cfg = #conn_cfg{pacing_enabled = PacingEnabled}} =
        State = settle_pending(DataSize + ?MAX_STREAM_FRAME_HEADER, State0),
    PacketSize = DataSize + ?PACKET_OVERHEAD,
    case stream_check(CCState, PacketSize, PacingEnabled, State) of
        {ok, NewCCState} ->
            Frame = {stream, StreamId, Offset, Data, Fin},
            Payload = quic_frame:encode_iodata(Frame),
            NewState = send_app_packet_internal(Payload, [Frame], State, NewCCState),
            {NewState, BytesSentSoFar + DataSize};
        {blocked_pacing, Delay} ->
            ?LOG_DEBUG(
                #{
                    what => stream_data_paced,
                    stream_id => StreamId,
                    data_size => DataSize,
                    pacing_delay_ms => Delay
                },
                ?QUIC_LOG_META
            ),
            QueuedState = queue_stream_data(StreamId, Offset, Data, Fin, State, Where),
            {maybe_set_pacing_timer(Delay, QueuedState), BytesSentSoFar};
        {blocked_cwnd, _Available} ->
            ?LOG_DEBUG(
                #{
                    what => stream_data_queued_cwnd,
                    stream_id => StreamId,
                    data_size => DataSize,
                    offset => Offset,
                    cwnd => quic_cc:cwnd(CCState),
                    bytes_in_flight => quic_cc:bytes_in_flight(CCState),
                    available_cwnd => _Available
                },
                ?QUIC_LOG_META
            ),
            {queue_stream_data(StreamId, Offset, Data, Fin, State, Where), BytesSentSoFar}
    end.

%% Approve up to KMax-1 additional same-size sends against CC/pacing,
%% consuming pacing tokens exactly as the one-at-a-time path would.
approve_more_chunks(CC, _Size, _Pacing, KMax, K) when K >= KMax ->
    {K, CC};
approve_more_chunks(CC, Size, true, KMax, K) ->
    %% One batched CC/pacing check for the rest of the run instead of
    %% a send_check per chunk.
    {KExtra, CC1} = quic_cc:send_check_run(CC, Size, KMax - K),
    {K + KExtra, CC1};
approve_more_chunks(CC, Size, false, KMax, K) ->
    %% Pacing off: count how many more chunks fit in the window,
    %% accounting each on a scratch copy so the checks see the chunks
    %% already approved. The real CC state is updated once for the run.
    {cwnd_room_chunks(CC, Size, KMax, K), CC}.

cwnd_room_chunks(_CC, _Size, KMax, K) when K >= KMax ->
    K;
cwnd_room_chunks(CC, Size, KMax, K) ->
    case cwnd_only_check(CC, Size) of
        {ok, _} -> cwnd_room_chunks(quic_cc:on_packet_sent(CC, Size), Size, KMax, K + 1);
        _ -> K
    end.

%% Send K CC-approved full-size chunks as one run: seal and hand each
%% wire packet to the socket, then update loss/CC/PN/counters and
%% rebuild #state{} ONCE for the whole run instead of once per packet.
send_stream_chunk_run(StreamId, Offset, Data, Fin, State0, BytesSentSoFar, Ctx, K) ->
    {chunked_ctx, MaxChunkSize, _PacketSize, HeaderPrefix, LengthVarint, _Where} = Ctx,
    %% A packet still pending from send coalescing goes out first so
    %% the wire order matches the send order.
    State = flush_pending_packet(flush_long_datagram(State0)),
    #state{
        dcid = DCID,
        app_keys = {ClientKeys, ServerKeys},
        pn_app = PNSpace,
        loss_state = LossState,
        cc_state = CCState,
        socket_state = SocketState,
        cfg = #conn_cfg{
            role = Role
        }
    } = State,
    EncryptKeys =
        case Role of
            client -> ClientKeys;
            server -> ServerKeys
        end,
    #crypto_keys{iv = IV, cipher = Cipher} = EncryptKeys,
    Key = quic_aead_ctx:aead_key(EncryptKeys),
    HP = quic_aead_ctx:hp_key(EncryptKeys),
    Now = erlang:monotonic_time(millisecond),
    PN0 = PNSpace#pn_space.next_pn,
    KeyPhase = get_current_key_phase(State),
    %% Build the run's frames and QUIC-frame payloads, then seal all K
    %% packets: one fused NIF call when available (header, nonce, AEAD
    %% and header protection in C), per-packet Erlang sealing otherwise.
    {Frames, Payloads0, Offset1, Rest} =
        build_run_payloads(K, StreamId, Offset, Data, HeaderPrefix, LengthVarint, MaxChunkSize),
    %% The run's last packet may end a flight; the chunk size leaves room for one byte.
    Payloads =
        case
            flight_end_immediate_ack(
                K * (MaxChunkSize + ?PACKET_OVERHEAD), (byte_size(Rest) > 0), CCState, State
            )
        of
            true -> with_immediate_ack_last(Payloads0);
            false -> Payloads0
        end,
    %% One PN length for the run, the one its last packet needs.
    FirstByte = short_header_first_byte(
        KeyPhase, send_pn_length(app, PN0 + length(Payloads) - 1, State), State
    ),
    Packets =
        case quic_aead_ctx:protect_run(Cipher, Key, IV, HP, PN0, FirstByte, DCID, Payloads) of
            {ok, Ps} ->
                Ps;
            fallback ->
                {Ps, _} = lists:mapfoldl(
                    fun(Payload, PN) ->
                        {
                            quic_aead:protect_short_packet(
                                Cipher, Key, IV, HP, PN, FirstByte, DCID, Payload
                            ),
                            PN + 1
                        }
                    end,
                    PN0,
                    Payloads
                ),
                Ps
        end,
    {SS1, TrackedRev, AmpState} = send_run(Packets, Frames, PN0, State, SocketState),
    %% One loss-tracker and one CC update for the run.
    {Loss1, CC1} =
        case TrackedRev of
            [] ->
                {LossState, CCState};
            _ ->
                Tracked = lists:reverse(TrackedRev),
                {
                    quic_loss:on_packets_sent_run(app, LossState, Tracked, Now),
                    quic_cc:on_packets_sent(CCState, [Sz || {_, Sz, _} <- Tracked])
                }
        end,
    %% RFC 9000 §10.1: the idle timer restarts on the first ack-eliciting
    %% send since the last receive (see send_app_packet_now/3).
    RestartIdle = not State#state.ack_eliciting_since_recv,
    bump(?C_PACKETS_SENT, K, State),
    bump(?C_BYTES_SENT, lists:sum([byte_size(P) || P <- Packets]), State),
    State1 = State#state{
        pn_app = PNSpace#pn_space{next_pn = PN0 + K},
        loss_state = Loss1,
        cc_state = CC1,
        socket_state = SS1,
        burst_sent = State#state.burst_sent + K,
        last_activity =
            case RestartIdle of
                true -> Now;
                false -> State#state.last_activity
            end,
        ack_eliciting_since_recv = true,
        pto_dirty = true
    },
    State2 = maybe_force_key_update(
        State1#state{mig = AmpState#state.mig, hs = AmpState#state.hs}, K
    ),
    send_stream_chunked_loop(
        StreamId, Offset1, Rest, Fin, State2, BytesSentSoFar + K * MaxChunkSize, Ctx
    ).

%% Split the run's data into K full chunks, building the stream frame
%% and QUIC-frame payload for each. Returns the leftover data and its
%% starting offset for the caller to continue with.
build_run_payloads(K, StreamId, Offset, Data, HeaderPrefix, LengthVarint, MaxChunkSize) ->
    build_run_payloads(
        K, StreamId, Offset, Data, HeaderPrefix, LengthVarint, MaxChunkSize, [], []
    ).

build_run_payloads(0, _Sid, Offset, Data, _HP, _LV, _MCS, FrAcc, PlAcc) ->
    {lists:reverse(FrAcc), lists:reverse(PlAcc), Offset, Data};
build_run_payloads(K, Sid, Offset, Data, HeaderPrefix, LengthVarint, MCS, FrAcc, PlAcc) ->
    <<Chunk:MCS/binary, Rest/binary>> = Data,
    Frame = {stream, Sid, Offset, Chunk, false},
    Payload = build_chunk_iodata(HeaderPrefix, Offset, LengthVarint, Chunk, Frame),
    build_run_payloads(
        K - 1,
        Sid,
        Offset + MCS,
        Rest,
        HeaderPrefix,
        LengthVarint,
        MCS,
        [Frame | FrAcc],
        [Payload | PlAcc]
    ).

with_immediate_ack_last([Last]) -> [[Last, quic_frame:encode(immediate_ack)]];
with_immediate_ack_last([P | Rest]) -> [P | with_immediate_ack_last(Rest)].

%% A run to an unvalidated address goes through the amplification limit
%% one datagram at a time; a held one is tracked as sent.
send_run(Packets, Frames, PN0, State, SocketState) ->
    case amp_room(State) of
        infinity ->
            {SS, Tracked} = send_run_packets(Packets, Frames, PN0, State, SocketState, []),
            {SS, Tracked, State};
        _ ->
            send_run_limited(Packets, Frames, PN0, State#state{socket_state = SocketState}, [])
    end.

send_run_limited([], [], _PN, State, Tracked) ->
    {State#state.socket_state, Tracked, State};
send_run_limited([Packet | Pkts], [Frame | Frs], PN, State0, Tracked) ->
    Size = byte_size(Packet),
    Room = amp_room(State0),
    Hold = must_hold(Size, Room, State0),
    State1 =
        case Hold of
            true -> State0;
            false -> send_held(Packet, State0)
        end,
    State = note_amp_send(Packet, Size, Room, Hold, State1),
    send_run_limited(Pkts, Frs, PN + 1, State, [{PN, Size, Frame} | Tracked]).

%% Hand the run's sealed packets to the socket; the socket state is
%% threaded explicitly so no #state{} copy happens per packet, and the
%% sends are collected as [{PN, Size, Frame}] (reversed) for
%% one batched loss/CC update afterwards. Packet I carries PN0 + I. A
%% refused packet is tracked too, so loss detection resends it.
send_run_packets(Packets, Frames, PN, State, SS, []) when
    SS =/= undefined, not ?QLOG_ENABLED((State#state.cfg)#conn_cfg.qlog_ctx)
->
    {IP, Port} = State#state.remote_addr,
    {SS1, Failed} = quic_socket:send_run(SS, IP, Port, Packets),
    {SS1, track_run(Packets, Frames, PN, Failed, 0, [])};
send_run_packets([], [], _PN, _State, SS, Tracked) ->
    {SS, Tracked};
send_run_packets([Packet | Pkts], [Frame | Frs], PN, State, SS, Tracked) ->
    PacketSize = byte_size(Packet),
    #state{remote_addr = {IP, Port}} = State,
    SendResult =
        case SS of
            undefined ->
                case gen_udp:send(State#state.socket, IP, Port, Packet) of
                    ok -> {ok, undefined};
                    {error, _} = E -> E
                end;
            _ ->
                quic_socket:send(SS, IP, Port, Packet)
        end,
    ?QLOG_EMIT_PACKET_SENT((State#state.cfg)#conn_cfg.qlog_ctx, #{
        packet_type => one_rtt,
        packet_number => PN,
        length => PacketSize,
        frames => [Frame]
    }),
    SS2 =
        case sent_socket_state(SendResult, PN, PacketSize) of
            undefined -> SS;
            SS1 -> SS1
        end,
    send_run_packets(Pkts, Frs, PN + 1, State, SS2, [{PN, PacketSize, Frame} | Tracked]).

%% Failed holds the run positions whose send failed; they are tracked like
%% the rest, so loss detection resends them.
track_run([], [], _PN, _Failed, _I, Tracked) ->
    Tracked;
track_run([Packet | Pkts], [Frame | Frs], PN, Failed, I, Tracked) ->
    Size = byte_size(Packet),
    case Failed =/= [] andalso lists:keyfind(I, 1, Failed) of
        {I, Reason} -> log_send_failed(Reason, PN, Size);
        false -> ok
    end,
    track_run(Pkts, Frs, PN + 1, Failed, I + 1, [{PN, Size, Frame} | Tracked]).

%% Build the iodata payload `[Header, Chunk]' for a chunked stream
%% send, reusing the pre-computed header pieces when `Offset > 0'.
%% On the `Offset =:= 0' first-chunk path the wire format needs a
%% different type byte (no OFF flag, no offset varint), so fall back
%% to the generic `quic_frame:encode_iodata/1' which handles that.
build_chunk_iodata(HeaderPrefix, Offset, LengthVarint, Chunk, _Frame) when Offset > 0 ->
    OffsetVarint = quic_varint:encode(Offset),
    [<<HeaderPrefix/binary, OffsetVarint/binary, LengthVarint/binary>>, Chunk];
build_chunk_iodata(_HeaderPrefix, 0, _LengthVarint, _Chunk, Frame) ->
    quic_frame:encode_iodata(Frame).

%% Cwnd-only check used when pacing is disabled. Keeps the call sites
%% uniform with {ok,_} / {blocked_cwnd,_} while avoiding any pacing work.
cwnd_only_check(CCState, Size) ->
    case quic_cc:can_send(CCState, Size) of
        true -> {ok, CCState};
        false -> {blocked_cwnd, quic_cc:available_cwnd(CCState)}
    end.

%% @doc Send stream data that requires chunking.
%%
%% Per-drain constants (MaxChunkSize, PacketSize) are cached
%% here once and threaded through send_stream_chunked_loop/9 instead of
%% being re-looked-up for every chunk via a tail-call back into
%% send_stream_data_fragmented_tracked/6. For a 10 MB upload this cuts
%% thousands of get_stream_urgency/2 / get_max_stream_data_per_packet/1
%% calls and record-pattern matches out of the hot send loop.
send_stream_chunked(StreamId, Offset, Data, Fin, State, BytesSentSoFar, MaxChunkSize, Where) ->
    PacketSize = MaxChunkSize + ?PACKET_OVERHEAD,
    %% Pre-compute the stream-frame header parts that stay constant
    %% across every mid-chunk packet in this drain. The type byte
    %% always carries OFF|LEN (mid-chunks have offset > 0 and
    %% fin = false). Only the offset varint is rebuilt per chunk.
    StreamIdVarint = quic_varint:encode(StreamId),
    LengthVarint = quic_varint:encode(MaxChunkSize),
    HeaderPrefix =
        <<(?FRAME_STREAM bor ?STREAM_FLAG_OFF bor ?STREAM_FLAG_LEN):8, StreamIdVarint/binary>>,
    Ctx = {chunked_ctx, MaxChunkSize, PacketSize, HeaderPrefix, LengthVarint, Where},
    send_stream_chunked_loop(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx).

%% Inner chunked-send loop. Cached values in `Ctx' never change within a
%% single drain. The final sub-MaxChunkSize remainder falls through to
%% `send_stream_single_packet/6' so a partial last chunk gets a correctly
%% sized packet (Length != MaxChunkSize) and can also carry a FIN.
send_stream_chunked_loop(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx) ->
    {chunked_ctx, MaxChunkSize, _PacketSize, _HeaderPrefix, _LengthVarint, Where} = Ctx,
    DataSize = byte_size(Data),
    case DataSize =< MaxChunkSize of
        true ->
            send_stream_single_packet(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Where);
        false ->
            send_stream_chunked_step(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx)
    end.

send_stream_chunked_step(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx) ->
    %% Requeue where the caller says, not always at the back: a remainder
    %% popped off the queue has to go back in front of the higher-offset
    %% entries it was ahead of, or the stream goes out on the wire
    %% interleaved for the rest of the transfer.
    {chunked_ctx, _, _, _, _, Where} = Ctx,
    case burst_exhausted(State) of
        true ->
            QueuedState = queue_stream_data(StreamId, Offset, Data, Fin, State, Where),
            {arm_burst_continuation(QueuedState), BytesSentSoFar};
        false ->
            send_stream_chunked_step_unbudgeted(
                StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx
            )
    end.

%% A packet pending from send coalescing has room left: the head of this
%% send fills it, so the pending frames do not leave in a short packet.
%% The pending frames stay ahead of this send's data on the wire.
send_stream_chunked_step_unbudgeted(
    StreamId, Offset, Data, Fin, #state{pend_size = PS} = State0, BytesSentSoFar, Ctx
) when PS > 0 ->
    {chunked_ctx, MaxChunkSize, _PacketSize, _HeaderPrefix, _LengthVarint, _Where} = Ctx,
    Room = MaxChunkSize - PS - ?MAX_STREAM_FRAME_HEADER,
    case Room >= ?MAX_STREAM_FRAME_HEADER of
        true ->
            %% The window may not hold the fuller packet: it then leaves as it is.
            case settle_pending(Room + ?MAX_STREAM_FRAME_HEADER, State0) of
                #state{pend_size = 0} = State ->
                    send_stream_chunked_run_step(
                        StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx
                    );
                State ->
                    fill_pending_packet(
                        StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx, Room
                    )
            end;
        false ->
            send_stream_chunked_run_step(
                StreamId, Offset, Data, Fin, flush_pending_packet(State0), BytesSentSoFar, Ctx
            )
    end;
send_stream_chunked_step_unbudgeted(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx) ->
    send_stream_chunked_run_step(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx).

fill_pending_packet(StreamId, Offset, Data, Fin, State, BytesSentSoFar, Ctx, Room) ->
    #state{cc_state = CCState, cfg = #conn_cfg{pacing_enabled = PacingEnabled}} = State,
    case stream_check(CCState, Room + ?PACKET_OVERHEAD, PacingEnabled, State) of
        {ok, NewCCState} ->
            <<Head:Room/binary, Rest/binary>> = Data,
            Frame = {stream, StreamId, Offset, Head, false},
            Payload = quic_frame:encode_iodata(Frame),
            State1 = send_app_packet_internal(Payload, [Frame], State, NewCCState),
            send_stream_chunked_loop(
                StreamId, Offset + Room, Rest, Fin, State1, BytesSentSoFar + Room, Ctx
            );
        _Blocked ->
            send_stream_chunked_run_step(
                StreamId, Offset, Data, Fin, flush_pending_packet(State), BytesSentSoFar, Ctx
            )
    end.

send_stream_chunked_run_step(StreamId, Offset, Data, Fin, State0, BytesSentSoFar, Ctx) ->
    {chunked_ctx, MaxChunkSize, PacketSize, _HeaderPrefix, _LengthVarint, Where} = Ctx,
    %% The run goes out after any pending coalesced packet, so that packet
    %% is in flight before the window is checked.
    #state{cc_state = CCState, cfg = #conn_cfg{pacing_enabled = PacingEnabled}} =
        State = flush_pending_packet(State0),
    case stream_check(CCState, PacketSize, PacingEnabled, State) of
        {ok, NewCCState} ->
            %% First chunk approved. Approve as many further full
            %% chunks as CC/pacing and the burst budget allow, then
            %% send the whole run with one bookkeeping pass: the
            %% per-packet #state{} rebuild in send_app_packet_now is
            %% the largest own-time item on the bulk-send profile.
            FullChunks = byte_size(Data) div MaxChunkSize,
            BudgetLeft = max(1, (State#state.cfg)#conn_cfg.burst_budget - State#state.burst_sent),
            %% The window room counts the first chunk too.
            CwndChunks = max(1, quic_cc:available_cwnd(CCState) div PacketSize),
            KMax = min(min(FullChunks, BudgetLeft), CwndChunks),
            {K, CCStateK} = approve_more_chunks(
                NewCCState, PacketSize, PacingEnabled, KMax, 1
            ),
            State1 = State#state{cc_state = CCStateK},
            send_stream_chunk_run(StreamId, Offset, Data, Fin, State1, BytesSentSoFar, Ctx, K);
        {blocked_pacing, Delay} ->
            ?LOG_DEBUG(
                #{
                    what => stream_data_paced_large,
                    stream_id => StreamId,
                    data_size => byte_size(Data),
                    pacing_delay_ms => Delay
                },
                ?QUIC_LOG_META
            ),
            QueuedState = queue_stream_data(StreamId, Offset, Data, Fin, State, Where),
            {maybe_set_pacing_timer(Delay, QueuedState), BytesSentSoFar};
        {blocked_cwnd, Available} ->
            %% Queue remaining data for later
            ?LOG_DEBUG(
                #{
                    what => stream_data_queued_cwnd_large,
                    stream_id => StreamId,
                    total_data_size => byte_size(Data),
                    offset => Offset,
                    bytes_sent_so_far => BytesSentSoFar,
                    cwnd => quic_cc:cwnd(CCState),
                    bytes_in_flight => quic_cc:bytes_in_flight(CCState),
                    available_cwnd => Available
                },
                ?QUIC_LOG_META
            ),
            {queue_stream_data(StreamId, Offset, Data, Fin, State, Where), BytesSentSoFar}
    end.

%% Queue a send the peer's flow-control window has no room for, rather
%% than returning an error. process_send_queue/1 drains it when MAX_DATA
%% or MAX_STREAM_DATA arrives. An error here is silently lost for
%% send_data_async callers, which are fire-and-forget and have no way to
%% retry, and the loss is invisible to both ends: the bytes never reach
%% the wire, so the peer cannot detect a gap, and the next send on the
%% stream simply continues from a later offset.
%%
%% The send offset is advanced at queue time so later sends on the stream
%% order behind this entry. QUIC reassembly is offset-based, so the order
%% the queued entries actually go out in does not matter.
queue_blocked_send(StreamId, Offset, Data, Fin, DataSize, State) ->
    QState = queue_stream_data(StreamId, Offset, Data, Fin, State),
    case QState#state.streams of
        #{StreamId := Stream} = Streams ->
            NewStream = Stream#stream_state{send_offset = Offset + DataSize},
            {ok, QState#state{streams = Streams#{StreamId := NewStream}}};
        _ ->
            {ok, QState}
    end.

%%====================================================================
%% Send queue and the urgency priority queue (RFC 9218)
%%====================================================================

%% Two queues hold what has to be sent. send_waiting has new data, stream by
%% stream in offset order (quic_stream_queue). send_queue has lost data to
%% send again, by urgency: it was counted against flow control when it was
%% first sent (RFC 9000 Section 4.1), so no window holds it back. The
%% counters send_queue_bytes, send_queue_count and send_queue_version cover
%% both.

%% Queue new stream data that cannot be sent now. Where is `back' for a
%% write, `front' for the rest of an entry taken off the queue.
%% Never refuses: the ceiling is checked once, when do_send_data/5 admits
%% the write, because part of it may already be on the wire by now.
queue_stream_data(StreamId, Offset, Data, Fin, State) ->
    queue_stream_data(StreamId, Offset, Data, Fin, State, back).

queue_stream_data(StreamId, Offset, Data, Fin, State, Where) ->
    %% Normalise to a binary: consumers like
    %% dequeue_small_stream_frame_tuple/1 hand the entry's data straight
    %% to quic_frame:encode/1, which requires a binary.
    DataBin =
        case is_binary(Data) of
            true -> Data;
            false -> iolist_to_binary(Data)
        end,
    DataSize = byte_size(DataBin),
    Entry = {stream_data, StreamId, Offset, DataBin, Fin, DataSize},
    #state{
        send_waiting = Waiting0,
        send_queue_bytes = QueueBytes,
        send_queue_count = QueueCount,
        send_queue_version = Version
    } = State,
    Urgency = get_stream_urgency(StreamId, State#state.streams),
    Waiting =
        case Where of
            back -> quic_stream_queue:in(Entry, Urgency, Waiting0);
            front -> quic_stream_queue:put_back(Entry, Urgency, Waiting0)
        end,
    State#state{
        send_waiting = Waiting,
        send_queue_bytes = QueueBytes + DataSize,
        send_queue_count = QueueCount + 1,
        send_queue_version = Version + 1
    }.

%% Get stream urgency (default 3 if stream not found)
get_stream_urgency(StreamId, Streams) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{urgency = Urgency}} -> Urgency;
        % Default urgency
        error -> 3
    end.

%% Process send queue when congestion window frees up
%% Processes streams in priority order (lower urgency = higher priority)
%% IMPORTANT: Must check BOTH congestion control AND flow control before sending
%% Fast path: if send_queue_count is 0 the queue is empty, so skip the
%% search for the next entry. We cannot use send_queue_bytes for
%% this check because a zero-byte FIN-only stream send (iodata of <<>>
%% with Fin=true) can be enqueued under pacing or congestion, leaving
%% bytes at 0 while a real entry is pending.
process_send_queue(#state{send_queue_count = 0} = State) ->
    State;
process_send_queue(#state{coalesce = true} = State) ->
    drain_send_queue(State);
process_send_queue(State) ->
    %% Coalescing stays on for the whole drain, so the tail of one entry
    %% waits for the head of the next instead of leaving in a packet of
    %% its own.
    end_coalescing(true, drain_send_queue(start_coalescing(true, State))).

drain_send_queue(#state{send_queue_count = 0} = State) ->
    State;
drain_send_queue(State) ->
    case burst_exhausted(State) of
        true -> arm_burst_continuation(State);
        false -> process_send_queue_unbudgeted(State)
    end.

process_send_queue_unbudgeted(State) ->
    case next_to_send(State) of
        empty ->
            State;
        {stream_data, StreamId, Offset, _Data, _Fin, DataSize} ->
            case check_send_queue_flow_control(StreamId, Offset, DataSize, State) of
                ok ->
                    send_waiting_entry(State);
                {blocked, _Reason} ->
                    %% An entry larger than the current window still has a
                    %% sendable prefix. Waiting for one grant big enough for
                    %% the whole entry stalls against a peer that extends its
                    %% window in small steps as it reads, because it sizes the
                    %% grant to what it consumed, never to what we have queued.
                    case blocked_head_allowance(StreamId, Offset, State) of
                        Allowed when Allowed > 0, Allowed < DataSize ->
                            send_waiting_prefix(Allowed, State);
                        _ ->
                            pass_blocked_stream(StreamId, Offset, DataSize, State)
                    end
            end;
        {retransmit_stream, _, _, _, _, _} = Entry ->
            send_queued_retransmit(Entry, State)
    end.

%% The entry to send next: the most urgent, and at the same urgency lost
%% data before new data, since the peer may not extend a window until the
%% hole is filled.
next_to_send(#state{send_queue = PQ, send_waiting = Waiting}) ->
    case {quic_pqueue:top(PQ), quic_stream_queue:next(Waiting)} of
        {empty, empty} -> empty;
        {empty, {_, New}} -> New;
        {{Urgency, _Lost}, {NewUrgency, New}} when NewUrgency < Urgency -> New;
        {{_, Lost}, _} -> Lost
    end.

%% A stream window holds back only its stream, a connection window all new
%% data (RFC 9000 Section 4.1). Neither holds back lost data, or a FIN alone.
%% The peer can be waiting for either before it returns credit.
pass_blocked_stream(StreamId, Offset, DataSize, #state{streams = Streams} = State) ->
    case Streams of
        #{StreamId := #stream_state{send_max_data = Max}} when
            Offset >= Max, Offset + DataSize > Max
        ->
            Waiting = quic_stream_queue:block(StreamId, State#state.send_waiting),
            process_send_queue(State#state{send_waiting = Waiting});
        _ ->
            case quic_pqueue:peek(State#state.send_queue) of
                {value, Lost} -> send_queued_retransmit(Lost, State);
                empty -> send_waiting_fin(State)
            end
    end.

send_waiting_fin(#state{send_waiting = Waiting} = State) ->
    case quic_stream_queue:next_empty(Waiting) of
        empty -> State;
        _ -> send_taken_entry(take_waiting(fun quic_stream_queue:take_empty/1, State))
    end.

send_queued_retransmit({retransmit_stream, StreamId, Offset, _, _, DataSize}, State) ->
    %% Exempt from flow control (already counted); the gate sizes the
    %% packet as send_retransmit_packet/2 does.
    Size = retransmit_stream_size(StreamId, Offset, DataSize),
    case quic_cc:can_send(State#state.cc_state, Size) of
        true ->
            send_retransmit_entry(State);
        false ->
            %% cwnd still blocking - leave queued, retried on next ACK
            State
    end.

%% The packet send_retransmit_packet/2 builds for one STREAM frame.
retransmit_stream_size(StreamId, Offset, DataSize) ->
    OffsetLen =
        case Offset of
            0 -> 0;
            _ -> quic_varint:encode_len(Offset)
        end,
    1 + quic_varint:encode_len(StreamId) + OffsetLen + quic_varint:encode_len(DataSize) +
        DataSize + ?RETRANSMIT_OVERHEAD.

%% Check flow control limits for queued data
%% Returns ok | {blocked, connection | {stream, StreamId}}
%% Takes the Offset from the queue entry since stream.send_offset may have
%% advanced past queued data positions (per PR #16 fix).
check_send_queue_flow_control(StreamId, Offset, DataSize, #state{
    max_data_remote = MaxDataRemote,
    data_sent = DataSent,
    streams = Streams
}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_max_data = SendMaxData} = Stream} ->
            %% Check connection-level flow control
            case DataSize =< conn_allowance(Stream, Offset, MaxDataRemote, DataSent) of
                false ->
                    {blocked, connection};
                true ->
                    %% Check stream-level flow control using the queue entry's Offset.
                    %% Data at Offset with DataSize must fit within SendMaxData
                    case Offset + DataSize =< SendMaxData of
                        false ->
                            {blocked, {stream, StreamId}};
                        true ->
                            ok
                    end
            end;
        error ->
            %% Stream not found: only the connection-level limit applies, and
            %% the send fails later.
            case DataSize =< MaxDataRemote - DataSent of
                false -> {blocked, connection};
                true -> ok
            end
    end.

%% Bytes of the entry at Offset that both connection and stream windows admit.
blocked_head_allowance(StreamId, Offset, #state{
    max_data_remote = MaxDataRemote,
    data_sent = DataSent,
    streams = Streams
}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_max_data = SendMaxData} = Stream} ->
            min(conn_allowance(Stream, Offset, MaxDataRemote, DataSent), SendMaxData - Offset);
        error ->
            MaxDataRemote - DataSent
    end.

%% How many bytes from Offset on this stream connection flow control
%% admits: the bytes up to the stream's highest offset sent are already
%% counted, so only what goes beyond it uses connection credit.
conn_allowance(#stream_state{send_highest = Highest}, Offset, MaxDataRemote, DataSent) ->
    Highest + (MaxDataRemote - DataSent) - Offset.

%% Count the bytes up to End on StreamId against connection flow
%% control, once each: only what lies beyond the highest offset sent so
%% far is new to the peer's count (RFC 9000 Section 4.1).
count_sent(StreamId, End, #state{streams = Streams, data_sent = DataSent} = State) ->
    case Streams of
        #{StreamId := #stream_state{send_highest = Highest} = Stream} when End > Highest ->
            State#state{
                streams = Streams#{StreamId := Stream#stream_state{send_highest = End}},
                data_sent = DataSent + (End - Highest)
            };
        _ ->
            State
    end.

%% The next new entry, taken off the queue and its counters.
take_waiting(State) ->
    take_waiting(fun quic_stream_queue:take/1, State).

take_waiting(Take, #state{send_queue_bytes = Bytes, send_queue_count = Count} = State) ->
    {Entry, Waiting} = Take(State#state.send_waiting),
    {Entry, State#state{
        send_waiting = Waiting,
        send_queue_bytes = max(0, Bytes - element(6, Entry)),
        send_queue_count = max(0, Count - 1)
    }}.

%% Send the next new entry, which both windows admit.
send_waiting_entry(State) ->
    send_taken_entry(take_waiting(State)).

%% Send the Allowed bytes of the next new entry that both windows admit. The
%% rest stays first of its stream.
send_waiting_prefix(Allowed, State) ->
    {{stream_data, StreamId, Offset, Data, Fin, _}, State1} = take_waiting(State),
    <<Head:Allowed/binary, Tail/binary>> = Data,
    State2 = queue_stream_data(StreamId, Offset + Allowed, Tail, Fin, State1, front),
    send_taken_entry({{stream_data, StreamId, Offset, Head, false, Allowed}, State2}).

%% What cannot be sent (cwnd, pacing or the burst budget) goes back first
%% of its stream, which stops the drain.
send_taken_entry({{stream_data, StreamId, Offset, Data, Fin, Size}, State1}) ->
    {State2, BytesSent} = send_stream_data_fragmented_tracked(
        StreamId, Offset, Data, Fin, State1, front
    ),
    %% Only update data_sent for connection-level flow control accounting.
    %% send_offset was already advanced when the data was first queued
    %% (in do_send_data) to prevent offset overlap bugs.
    State3 = count_sent(StreamId, Offset + BytesSent, State2),
    %% A queued write that carried FIN closes the send side only
    %% here: do_send_data could not mark it (the write was still
    %% queued). The queue-count check rules out a zero-length FIN
    %% entry that was re-queued rather than sent (0 =:= 0 lies).
    EntrySent =
        BytesSent =:= Size andalso
            State3#state.send_queue_count =:= State1#state.send_queue_count,
    State4 = fin_sent_if(Fin andalso EntrySent, StreamId, State3),
    continue_drain(State1, State4).

%% Send the next lost data again: via the CC-checked retransmit path. No
%% data_sent bump and no flow-control consumption (those were accounted on
%% the original send).
send_retransmit_entry(State) ->
    #state{send_queue = PQ, send_queue_bytes = Bytes, send_queue_count = Count} = State,
    {{value, {retransmit_stream, StreamId, Offset, Data, Fin, DataSize}}, NewPQ} =
        quic_pqueue:out(PQ),
    State1 = State#state{
        send_queue = NewPQ,
        send_queue_bytes = max(0, Bytes - DataSize),
        send_queue_count = max(0, Count - 1)
    },
    continue_drain(
        State1, send_retransmit_frames_cc([{stream, StreamId, Offset, Data, Fin}], State1)
    ).

%% An entry that was queued again could not be sent, and nor can the next.
%% The version counter tells without comparing the queues.
continue_drain(#state{send_queue_version = Version}, #state{send_queue_version = Version} = State) ->
    process_send_queue(State);
continue_drain(_Before, State) ->
    State.

%% Send data that was queued before connection was established. The
%% writes go out as one batch, as coalesced_sends/2 does for writes
%% queued together in `connected', so they share packets.
send_pending_data([], State) ->
    State;
send_pending_data(Pending, State0) ->
    Coalesce = tl(Pending) =/= [],
    State1 = lists:foldl(fun send_pending_entry/2, start_coalescing(Coalesce, State0), Pending),
    end_coalescing(Coalesce, State1).

send_pending_entry({StreamId, Data, Fin}, State) ->
    %% Accepted before the handshake finished; refusing it now would drop it.
    case do_send_data(StreamId, Data, Fin, State, force) of
        {ok, NewState} -> NewState;
        {error, _Reason} -> State
    end.

%% RFC 9000 Section 3.5: STOP_SENDING MUST be answered with RESET_STREAM
%% while our send side is open, and carries the peer's code over. The
%% reset is what closes the peer's side of the stream; without it the peer
%% waits on a stream we have stopped writing to. Only a stream that already
%% existed, and one we can send on, has a send side to reset.
answer_stop_sending(StreamId, ErrorCode, StreamsBefore, State) ->
    %% A stream this STOP_SENDING opened has sent nothing yet: its
    %% sending part is in "Ready" and is reset too.
    SendDone =
        case maps:find(StreamId, StreamsBefore) of
            {ok, #stream_state{send_done = Done}} -> Done;
            error -> not maps:is_key(StreamId, State#state.streams)
        end,
    case (not SendDone) andalso can_send_on_stream(StreamId, State) of
        true ->
            {ok, Reset} = reset_own_stream(StreamId, ErrorCode, fun do_close_stream/3, State),
            Reset;
        false ->
            State
    end.

%% A reset quic sends on its own: RESET_STREAM_AT keeping the stream's
%% reliable size, capped at what was written and the peer's limits, when the
%% owner set one and the peer advertised reset_stream_at; else Plain, a RESET_STREAM.
reset_own_stream(
    StreamId, ErrorCode, Plain, #state{streams = Streams, transport_params = TP} = State
) ->
    case {Streams, maps:get(reset_stream_at, TP, false)} of
        {#{StreamId := #stream_state{reliable_size = Size, send_offset = Sent} = Stream}, true} when
            is_integer(Size)
        ->
            Reliable = min(min(Size, Sent), reset_at_limit(Stream, State)),
            Code = first_reset_code(ErrorCode, Stream),
            case do_reset_stream_at_with_stream(StreamId, Code, Reliable, Stream, State) of
                {ok, _} = Ok -> Ok;
                {error, _} -> Plain(StreamId, Code, State)
            end;
        _ ->
            Plain(StreamId, ErrorCode, State)
    end.

first_reset_code(_ErrorCode, #stream_state{send_reset_error = Code}) when is_integer(Code) -> Code;
first_reset_code(ErrorCode, _Stream) -> ErrorCode.

%% Send RESET_STREAM (RFC 9000 §3.2): closes the SEND direction only.
%% The recv side stays alive so the caller can still issue
%% stop_sending and receive frames from the peer until the peer
%% closes its own send side. Drop the stream from the map only when
%% both directions are terminated.
do_close_stream(StreamId, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_done = true}} ->
            {ok, State};
        {ok, StreamState} ->
            case StreamState#stream_state.deadline_timer of
                undefined -> ok;
                Timer -> erlang:cancel_timer(Timer)
            end,
            {reset_stream, _, Code, FinalSize} =
                ResetFrame = reset_frame(StreamId, ErrorCode, StreamState, State),
            NewState = send_frame(ResetFrame, State),
            %% Reliable Size 0 from here on (draft-ietf-quic-reliable-stream-reset-11 Section 5.2).
            UpdatedStream = StreamState#stream_state{
                state = reset,
                deadline_timer = undefined,
                send_done = true,
                send_offset = FinalSize,
                send_reset_at = 0,
                send_reset_error = Code
            },
            %% Purge any queued STREAM frames so nothing is sent after the reset.
            State1 = drop_parked(StreamId, purge_stream_send_queue(StreamId, NewState)),
            State2 = State1#state{
                streams = maps:put(StreamId, UpdatedStream, State1#state.streams)
            },
            {ok, maybe_reclaim_stream(StreamId, State2)};
        error ->
            {error, unknown_stream}
    end.

%% Ask for `{quic, Conn, {stream_acked, StreamId}}' once the peer has
%% acknowledged every byte of the stream up to its FIN. The errors are
%% send_data's: nothing to wait for once the send side is done.
do_notify_stream_acked(StreamId, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_done = true}} ->
            {error, stream_closed};
        {ok, #stream_state{send_reset_at = RS}} when RS =/= undefined ->
            {error, stream_closed};
        {ok, Stream} ->
            case can_send_on_stream(StreamId, State) of
                true ->
                    {ok, State#state{
                        streams = Streams#{StreamId := Stream#stream_state{notify_acked = true}}
                    }};
                false ->
                    {error, stream_state_error}
            end;
        error ->
            {error, unknown_stream}
    end.

%% Repeats our RESET_STREAM_AT's code and final size (draft-ietf-quic-reliable-stream-reset-11 Section 5.2).
reset_frame(StreamId, ErrorCode, #stream_state{send_reset_at = undefined} = Stream, State) ->
    {reset_stream, StreamId, ErrorCode, reset_final_size(StreamId, Stream, State)};
reset_frame(
    StreamId, _ErrorCode, #stream_state{send_reset_error = Code, send_offset = Final}, _State
) ->
    {reset_stream, StreamId, Code, Final}.

%% The stream is no longer waiting for its FIN or RESET_STREAM_AT reclaim.
drop_parked(StreamId, #state{pending_send_reset_at = R, pending_fin_reclaim = F} = State) ->
    State#state{
        pending_send_reset_at = maps:remove(StreamId, R),
        pending_fin_reclaim = maps:remove(StreamId, F)
    }.

%% Request peer to stop sending on a stream (RFC 9000 Section 19.5)
do_stop_sending(StreamId, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, _StreamState} ->
            %% Send STOP_SENDING frame
            StopFrame = {stop_sending, StreamId, ErrorCode},
            NewState = send_frame(StopFrame, State),
            {ok, NewState};
        error ->
            {error, unknown_stream}
    end.

%% RESET_STREAM_AT: Reset stream with reliable delivery up to ReliableSize
%% (draft-ietf-quic-reliable-stream-reset-11 Section 5)
do_reset_stream_at(
    StreamId,
    ErrorCode,
    ReliableSize,
    #state{streams = Streams, transport_params = TP} = State
) ->
    case maps:get(reset_stream_at, TP, false) of
        false ->
            {error, not_supported};
        true ->
            case maps:find(StreamId, Streams) of
                {ok, StreamState} ->
                    do_reset_stream_at_with_stream(
                        StreamId, ErrorCode, ReliableSize, StreamState, State
                    );
                error ->
                    {error, unknown_stream}
            end
    end.

do_reset_stream_at_with_stream(StreamId, ErrorCode, ReliableSize, StreamState, State) ->
    Written = StreamState#stream_state.send_offset,
    case validate_reset_stream_at(ReliableSize, Written, ErrorCode, StreamState) of
        ok ->
            FinalSize = reset_at_final_size(StreamId, ReliableSize, StreamState, State),
            case FinalSize =< reset_at_limit(StreamState, State) of
                true ->
                    execute_reset_stream_at(
                        StreamId,
                        ErrorCode,
                        ReliableSize,
                        FinalSize,
                        StreamState,
                        State
                    );
                false ->
                    {error, flow_control_blocked}
            end;
        {error, _} = Error ->
            Error
    end.

%% What was sent plus the queued reliable bytes, then fixed (draft-ietf-quic-reliable-stream-reset-11 Section 4).
reset_at_final_size(
    _StreamId, _ReliableSize, #stream_state{send_reset_at = RS} = Stream, _State
) when
    RS =/= undefined
->
    Stream#stream_state.send_offset;
reset_at_final_size(StreamId, ReliableSize, Stream, State) ->
    max(ReliableSize, reset_final_size(StreamId, Stream, State)).

%% The largest final size the peer's stream and connection limits allow.
reset_at_limit(#stream_state{send_max_data = Max} = Stream, State) ->
    min(Max, conn_allowance(Stream, 0, State#state.max_data_remote, State#state.data_sent)).

validate_reset_stream_at(ReliableSize, FinalSize, ErrorCode, StreamState) ->
    ExistingReliable = StreamState#stream_state.send_reset_at,
    ExistingError = StreamState#stream_state.send_reset_error,
    case ReliableSize > FinalSize of
        true ->
            {error, {invalid_reliable_size, ReliableSize, FinalSize}};
        false ->
            validate_reset_stream_at_constraints(
                ReliableSize,
                ErrorCode,
                ExistingReliable,
                ExistingError
            )
    end.

validate_reset_stream_at_constraints(ReliableSize, ErrorCode, ExistingReliable, ExistingError) ->
    case ExistingReliable =/= undefined andalso ReliableSize > ExistingReliable of
        true ->
            {error, cannot_increase_reliable_size};
        false ->
            case ExistingError =/= undefined andalso ErrorCode =/= ExistingError of
                true ->
                    {error, cannot_change_error_code};
                false ->
                    ok
            end
    end.

execute_reset_stream_at(
    StreamId,
    ErrorCode,
    ReliableSize,
    FinalSize,
    StreamState,
    State
) ->
    %% Cancel deadline timer if any
    case StreamState#stream_state.deadline_timer of
        undefined -> ok;
        Timer -> erlang:cancel_timer(Timer)
    end,
    %% Send RESET_STREAM_AT frame
    Frame = {reset_stream_at, StreamId, ErrorCode, FinalSize, ReliableSize},
    NewState = send_frame(Frame, State),
    %% Truncate send buffer beyond ReliableSize
    TruncatedBuffer = truncate_send_buffer(StreamState#stream_state.send_buffer, ReliableSize),
    UpdatedStream = StreamState#stream_state{
        state = reset,
        send_offset = FinalSize,
        send_reset_at = ReliableSize,
        send_reset_error = ErrorCode,
        send_buffer = TruncatedBuffer,
        deadline_timer = undefined
    },
    %% Drop queued STREAM data at/after ReliableSize; keep < ReliableSize for
    %% delivery (the reliable-reset guarantee).
    State1 = trim_stream_send_queue(StreamId, ReliableSize, NewState),
    State2 = State1#state{streams = maps:put(StreamId, UpdatedStream, State1#state.streams)},
    {ok, settle_send_reset_at(StreamId, State2)}.

%% Send side of a local RESET_STREAM_AT is done once no data below ReliableSize
%% remains queued or in flight. Until then, track it so the ack path can finish
%% the reclaim when the last reliable bytes are acked.
settle_send_reset_at(StreamId, State) ->
    RS = (maps:get(StreamId, State#state.streams))#stream_state.send_reset_at,
    case send_pending(StreamId, RS, State) of
        false ->
            mark_send_done_and_reclaim(StreamId, State);
        true ->
            State#state{
                pending_send_reset_at =
                    maps:put(StreamId, RS, State#state.pending_send_reset_at)
            }
    end.

%% Mark the send side terminal and try to reclaim. recv_done (for bidi) still
%% gates the actual removal inside maybe_reclaim_stream/2. A stream that is
%% done is no longer parked.
mark_send_done_and_reclaim(StreamId, State0) ->
    State = drop_parked(StreamId, State0),
    case maps:find(StreamId, State#state.streams) of
        {ok, S} ->
            State1 = State#state{
                streams = maps:put(
                    StreamId, S#stream_state{send_done = true}, State#state.streams
                )
            },
            tell_owner_stream_acked(StreamId, S, State1),
            maybe_reclaim_stream(StreamId, State1);
        error ->
            State
    end.

%% Everything up to the FIN is acknowledged ("Data Recvd", RFC 9000
%% Section 3.1). Only for a stream that asked (quic:notify_stream_acked/2),
%% sent its FIN and was never reset: a reset ends it in "Reset Sent" or
%% "Reset Recvd" instead, and it is done once at most (send_done was false).
tell_owner_stream_acked(
    StreamId,
    #stream_state{
        send_done = false, send_fin = true, send_reset_at = undefined, notify_acked = true
    },
    #state{owner = Owner}
) ->
    Owner ! {quic, self(), {stream_acked, StreamId}},
    ok;
tell_owner_stream_acked(_StreamId, _Stream, _State) ->
    ok.

%% Drop queued STREAM/retransmit entries for StreamId at/after ReliableSize;
%% truncate a straddling entry to ReliableSize - Offset (clearing Fin); keep
%% entries fully below. Mirrors remove_stream_from_queue/2 bookkeeping and bumps
%% send_queue_version since entry payloads change.
trim_stream_send_queue(StreamId, ReliableSize, #state{send_queue = PQ} = State) ->
    {WaitingBytes, WaitingCount, Waiting} =
        quic_stream_queue:truncate(StreamId, ReliableSize, State#state.send_waiting),
    {NewQueues, RemovedBytes, RemovedCount} =
        lists:foldl(
            fun(I, {Queues, Bytes, Count}) ->
                {Kept, DBytes, DCount} = trim_bucket(element(I, PQ), StreamId, ReliableSize),
                {[Kept | Queues], Bytes + DBytes, Count + DCount}
            end,
            {[], WaitingBytes, WaitingCount},
            lists:seq(1, 8)
        ),
    State#state{
        send_queue = list_to_tuple(lists:reverse(NewQueues)),
        send_waiting = Waiting,
        send_queue_bytes = max(0, State#state.send_queue_bytes - RemovedBytes),
        send_queue_count = max(0, State#state.send_queue_count - RemovedCount),
        send_queue_version = State#state.send_queue_version + 1
    }.

%% Trim one priority bucket. DCount counts fully-dropped entries only (a
%% truncated entry stays in the queue).
trim_bucket(Q, StreamId, ReliableSize) ->
    lists:foldl(
        fun(Entry, {QAcc, DBytes, DCount}) ->
            case trim_entry(Entry, StreamId, ReliableSize) of
                keep ->
                    {queue:in(Entry, QAcc), DBytes, DCount};
                {truncate, NewEntry, Removed} ->
                    {queue:in(NewEntry, QAcc), DBytes + Removed, DCount};
                {drop, Removed} ->
                    {QAcc, DBytes + Removed, DCount + 1}
            end
        end,
        {queue:new(), 0, 0},
        queue:to_list(Q)
    ).

trim_entry(
    {retransmit_stream = Tag, SId, Offset, Data, _Fin, DataSize}, StreamId, ReliableSize
) when
    SId =:= StreamId
->
    if
        Offset >= ReliableSize ->
            {drop, DataSize};
        Offset + DataSize =< ReliableSize ->
            keep;
        true ->
            KeepLen = ReliableSize - Offset,
            Truncated = binary:part(iolist_to_binary(Data), 0, KeepLen),
            {truncate, {Tag, SId, Offset, Truncated, false, KeepLen}, DataSize - KeepLen}
    end;
trim_entry(_Entry, _StreamId, _ReliableSize) ->
    keep.

%% RFC 9000 Section 4.5: the final size of a stream we reset covers what
%% we sent, and a FIN already sent fixed it. New data still queued is
%% dropped with the reset, but a later write, its FIN included, can go out
%% ahead of it: send_highest is the highest offset sent.
reset_final_size(
    StreamId, #stream_state{send_offset = Offset, send_highest = Highest}, State
) ->
    case quic_stream_queue:first_offset(StreamId, State#state.send_waiting) of
        undefined -> max(Offset, Highest);
        Unsent -> max(min(Offset, Unsent), Highest)
    end.

%% True while data of StreamId below Limit is still owed: in flight, or
%% queued. The in-flight list is the short one, so it is asked first.
send_pending(StreamId, Limit, State) ->
    quic_loss:stream_has_unacked_below(State#state.loss_state, StreamId, Limit) orelse
        stream_has_queued_below(StreamId, Limit, State).

%% True if the send queue holds STREAM/retransmit data for StreamId starting
%% before ReliableSize (reliable bytes still owed).
stream_has_queued_below(StreamId, ReliableSize, #state{send_queue = PQ} = State) ->
    waiting_below(StreamId, ReliableSize, State) orelse
        (may_hold_lost_data(StreamId, State) andalso
            queued_below(StreamId, ReliableSize, PQ)).

waiting_below(StreamId, ReliableSize, State) ->
    case quic_stream_queue:first_offset(StreamId, State#state.send_waiting) of
        undefined -> false;
        Offset -> Offset < ReliableSize
    end.

%% False when no lost data of the stream is queued, so the scan of every
%% bucket is skipped: enqueue_retransmit_stream/5 sets retransmit_queued. A
%% stream we do not know is scanned.
may_hold_lost_data(StreamId, #state{streams = Streams}) ->
    case Streams of
        #{StreamId := #stream_state{retransmit_queued = Queued}} -> Queued;
        _ -> true
    end.

queued_below(StreamId, ReliableSize, PQ) ->
    lists:any(
        fun(I) ->
            lists:any(
                fun({retransmit_stream, SId, Offset, _Data, _Fin, _DataSize}) ->
                    SId =:= StreamId andalso Offset < ReliableSize
                end,
                queue:to_list(element(I, PQ))
            )
        end,
        lists:seq(1, 8)
    ).

%% Truncate send buffer to only keep data up to ReliableSize
truncate_send_buffer(Buffer, ReliableSize) when is_list(Buffer) ->
    lists:filter(
        fun({Offset, _Data}) ->
            %% Keep chunk if it starts before ReliableSize
            Offset < ReliableSize
        end,
        Buffer
    );
truncate_send_buffer(Buffer, _ReliableSize) ->
    %% Empty or other buffer type - return as-is
    Buffer.

%% Set stream priority (RFC 9218)
do_set_stream_priority(StreamId, Urgency, Incremental, #state{streams = Streams} = State) when
    Urgency >= 0, Urgency =< 7, is_boolean(Incremental)
->
    case maps:find(StreamId, Streams) of
        {ok, StreamState} ->
            NewStreamState = StreamState#stream_state{
                urgency = Urgency,
                incremental = Incremental
            },
            {ok, State#state{
                streams = maps:put(StreamId, NewStreamState, Streams),
                send_waiting = quic_stream_queue:set_urgency(
                    StreamId, Urgency, State#state.send_waiting
                )
            }};
        error ->
            {error, unknown_stream}
    end;
do_set_stream_priority(_StreamId, _Urgency, _Incremental, _State) ->
    {error, invalid_priority}.

%% Get stream priority (RFC 9218)
do_get_stream_priority(StreamId, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, StreamState} ->
            {ok, {StreamState#stream_state.urgency, StreamState#stream_state.incremental}};
        error ->
            {error, unknown_stream}
    end.

%% Set congestion control algorithm
do_set_congestion_control(Algorithm, #state{cc_state = OldCC} = State) when
    Algorithm =:= newreno; Algorithm =:= bbr; Algorithm =:= cubic
->
    #state{cfg = #conn_cfg{cc_opts = Opts}} = State,
    NewCC = quic_cc:new(Algorithm, Opts#{max_datagram_size => quic_cc:max_datagram_size(OldCC)}),
    {ok, State#state{cc_state = with_flight(NewCC, State#state.loss_state)}};
do_set_congestion_control(_Algorithm, _State) ->
    {error, invalid_algorithm}.

%% A new controller takes over the packets already in flight (RFC 9002 Appendix B.4).
with_flight(CC, undefined) ->
    CC;
with_flight(CC, LossState) ->
    case quic_loss:bytes_in_flight(LossState) of
        0 -> CC;
        Outstanding -> quic_cc:on_packet_sent(CC, Outstanding)
    end.

%% Set stream deadline
do_set_stream_deadline(StreamId, TimeoutMs, Opts, State) when
    is_integer(TimeoutMs), TimeoutMs > 0, is_map(Opts)
->
    Action = maps:get(action, Opts, both),
    ErrorCode = maps:get(error_code, Opts, ?QUIC_STREAM_DEADLINE_EXCEEDED),
    case lists:member(Action, [reset, notify, both]) of
        true when ?IS_VARINT(ErrorCode) ->
            arm_stream_deadline(StreamId, TimeoutMs, Action, ErrorCode, State);
        true ->
            {error, invalid_error_code};
        false ->
            {error, invalid_action}
    end;
do_set_stream_deadline(_StreamId, TimeoutMs, _Opts, _State) when
    is_integer(TimeoutMs), TimeoutMs > 0
->
    {error, badarg};
do_set_stream_deadline(_StreamId, _TimeoutMs, _Opts, _State) ->
    {error, invalid_timeout}.

arm_stream_deadline(StreamId, TimeoutMs, Action, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, StreamState} ->
            %% Cancel existing deadline timer if any
            case StreamState#stream_state.deadline_timer of
                undefined -> ok;
                OldTimer -> erlang:cancel_timer(OldTimer)
            end,
            %% Calculate absolute deadline
            Now = erlang:system_time(millisecond),
            Deadline = Now + TimeoutMs,
            %% Start new timer
            TimerRef = erlang:start_timer(TimeoutMs, self(), {stream_deadline, StreamId}),
            NewStreamState = StreamState#stream_state{
                deadline = Deadline,
                deadline_timer = TimerRef,
                deadline_action = Action,
                deadline_error_code = ErrorCode
            },
            {ok, State#state{
                streams = maps:put(StreamId, NewStreamState, Streams)
            }};
        error ->
            {error, unknown_stream}
    end.

%% Cancel stream deadline
do_cancel_stream_deadline(StreamId, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, StreamState} ->
            %% Cancel timer if exists
            case StreamState#stream_state.deadline_timer of
                undefined -> ok;
                Timer -> erlang:cancel_timer(Timer)
            end,
            NewStreamState = StreamState#stream_state{
                deadline = undefined,
                deadline_timer = undefined
            },
            {ok, State#state{
                streams = maps:put(StreamId, NewStreamState, Streams)
            }};
        error ->
            {error, unknown_stream}
    end.

%% Get stream deadline info
do_get_stream_deadline(StreamId, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{deadline = undefined}} ->
            {error, no_deadline};
        {ok, #stream_state{deadline = infinity, deadline_action = Action}} ->
            {ok, {infinity, Action}};
        {ok, #stream_state{deadline = Deadline, deadline_action = Action}} ->
            Now = erlang:system_time(millisecond),
            Remaining = max(0, Deadline - Now),
            {ok, {Remaining, Action}};
        error ->
            {error, unknown_stream}
    end.

%% Handle stream deadline expiration
handle_stream_deadline_expired(
    StreamId,
    #state{
        streams = Streams,
        owner = Owner
    } = State
) ->
    case maps:find(StreamId, Streams) of
        {ok,
            #stream_state{
                deadline_action = Action,
                deadline_error_code = ErrorCode,
                state = StreamState
            } = Stream} when StreamState =/= closed, StreamState =/= reset ->
            %% Clear the deadline timer from stream state
            Stream1 = Stream#stream_state{
                deadline = undefined,
                deadline_timer = undefined
            },
            Streams1 = maps:put(StreamId, Stream1, Streams),
            State1 = State#state{streams = Streams1},
            %% Notify owner if requested
            case Action of
                notify ->
                    Owner ! {quic, self(), {stream_deadline, StreamId}},
                    {ok, State1};
                reset ->
                    reset_own_stream(StreamId, ErrorCode, fun do_close_stream_deadline/3, State1);
                both ->
                    Owner ! {quic, self(), {stream_deadline, StreamId}},
                    reset_own_stream(StreamId, ErrorCode, fun do_close_stream_deadline/3, State1)
            end;
        {ok, _ClosedStream} ->
            %% Stream already closed
            {error, stream_closed};
        error ->
            %% Stream doesn't exist
            {error, unknown_stream}
    end.

%% Close stream due to deadline expiry (sends RESET_STREAM)
do_close_stream_deadline(StreamId, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, StreamState} ->
            %% Send RESET_STREAM frame
            {reset_stream, _, Code, FinalSize} =
                ResetFrame = reset_frame(StreamId, ErrorCode, StreamState, State),
            NewState = send_frame(ResetFrame, State),
            %% Local RESET_STREAM closes our send side; purge any queued frames
            %% so nothing is emitted after the reset, then reclaim if terminal.
            NewStreamState = StreamState#stream_state{
                state = reset,
                send_buffer = [],
                send_done = true,
                send_offset = FinalSize,
                send_reset_at = 0,
                send_reset_error = Code,
                deadline = undefined,
                deadline_timer = undefined
            },
            State1 = drop_parked(StreamId, purge_stream_send_queue(StreamId, NewState)),
            State2 = State1#state{
                streams = maps:put(StreamId, NewStreamState, State1#state.streams)
            },
            {ok, maybe_reclaim_stream(StreamId, State2)};
        error ->
            {error, unknown_stream}
    end.

%% Initiate connection close
initiate_close(
    Reason, #state{mig = #mig{path_validation_timer = PathTimer, alt_paths = Paths}} = State
) ->
    %% Cancel path validation timer if active
    cancel_timer(PathTimer),
    State1 = State#state{
        mig = (State#state.mig)#mig{
            path_validation_timer = undefined,
            path_validation_token = undefined,
            alt_paths = [cancel_probe_timer(P) || P <- Paths]
        }
    },
    CloseFrame = local_close_frame(Reason),
    case State1#state.app_keys of
        _ when Reason =:= idle_timeout; Reason =:= path_validation_failed ->
            %% RFC 9000 Sections 10.1 and 9.3.2: these close silently.
            State1#state{close_reason = Reason};
        undefined ->
            emit_close_at_level(select_close_level(handshake, State1), CloseFrame, State1#state{
                close_reason = Reason
            });
        _ ->
            emit_close_at_level(app, CloseFrame, closing(Reason, app, CloseFrame, State1))
    end.

%% A close without an application error code is APPLICATION_ERROR, a
%% transport code, so it goes in a 0x1c frame (RFC 9000 Section 20.1).
local_close_frame(normal) ->
    {connection_close, application, ?QUIC_NO_ERROR, undefined, <<>>};
local_close_frame({app_error, Code, Phrase}) when is_integer(Code), is_binary(Phrase) ->
    {connection_close, application, Code, undefined, Phrase};
local_close_frame(_) ->
    {connection_close, transport, ?QUIC_APPLICATION_ERROR, 0, <<>>}.

%% Send PROTOCOL_VIOLATION transport error (RFC 9000)
%% Used when a peer violates the protocol (e.g., RFC 9221 datagram violations)
send_protocol_violation(Reason, State) ->
    close_with_transport_error(?QUIC_PROTOCOL_VIOLATION, Reason, State).

%% Emit CONNECTION_CLOSE at the requested encryption level.
%% Picks the right keys (initial/handshake/app) and encodes the frame in a
%% packet of that level. Falls back to the next-lower available level when
%% the preferred one has no keys yet (app -> handshake -> initial).
%% This fixes the case where a handshake-time violation used to silently drop
%% the CLOSE frame because only the 1-RTT send path was wired.
close_with_error(Level, Class, Code, FrameType, Reason, State) ->
    CloseFrame = {connection_close, Class, Code, FrameType, Reason},
    emit_local_close(Level, {Class, Code, Reason}, CloseFrame, State).

%% RFC 9000 Section 10.2.1: a closing connection repeats the
%% CONNECTION_CLOSE it sent, never a different one.
emit_local_close(_Level, _Reason, _CloseFrame, #state{closing_frame = {_, _}} = State) ->
    State;
emit_local_close(Level, Reason, CloseFrame, State) ->
    CloseLevel = select_close_level(Level, State),
    emit_close_at_level(CloseLevel, CloseFrame, closing(Reason, CloseLevel, CloseFrame, State)).

%% RFC 9000 Section 10.2.2: a close that follows the peer's is never resent.
closing(Reason, Level, Frame, #state{close_reason = undefined} = State) ->
    State#state{close_reason = Reason, closing_frame = {Level, Frame}};
closing(Reason, Level, Frame, #state{close_reason = {pending_close, _, _, _}} = State) ->
    State#state{close_reason = Reason, closing_frame = {Level, Frame}};
closing(Reason, _Level, _Frame, State) ->
    State#state{close_reason = Reason}.

select_close_level(app, #state{app_keys = AppKeys}) when AppKeys =/= undefined ->
    app;
select_close_level(app, State) ->
    select_close_level(handshake, State);
select_close_level(handshake, #state{hs = #hs{handshake_keys = HSKeys}}) when
    HSKeys =/= undefined
->
    handshake;
select_close_level(handshake, State) ->
    select_close_level(initial, State);
select_close_level(initial, #state{hs = #hs{initial_keys = InitKeys}}) when
    InitKeys =/= undefined
->
    initial;
select_close_level(_, _) ->
    none.

%% RFC 9000 Section 10.2.3: until the handshake is confirmed the close
%% also goes out at the levels below Level the peer may still be reading.
emit_close_at_level(Level, CloseFrame, State) ->
    lists:foldl(
        fun(L, S) -> emit_close_in(L, handshake_close_frame(L, CloseFrame), S) end,
        State,
        close_levels(Level, State)
    ).

close_levels(none, _State) ->
    [];
close_levels(Level, #state{loss_state = LossState} = State) when LossState =/= undefined ->
    case quic_loss:handshake_confirmed(LossState) of
        true -> [Level];
        false -> lower_close_levels(Level, State) ++ [Level]
    end;
close_levels(Level, State) ->
    lower_close_levels(Level, State) ++ [Level].

%% A server cannot know which keys the client has; a client knows the
%% server has Handshake keys once it has them itself.
lower_close_levels(app, #state{cfg = #conn_cfg{role = client}} = State) ->
    [L || L <- [select_close_level(handshake, State)], L =/= none];
lower_close_levels(_Level, #state{cfg = #conn_cfg{role = client}}) ->
    [];
lower_close_levels(Level, #state{hs = HS}) ->
    Below =
        case Level of
            app -> [{initial, HS#hs.initial_keys}, {handshake, HS#hs.handshake_keys}];
            handshake -> [{initial, HS#hs.initial_keys}];
            initial -> []
        end,
    [L || {L, Keys} <- Below, Keys =/= undefined].

%% RFC 9000 Section 10.2.3: an application close sent in an Initial or
%% Handshake packet becomes a 0x1c APPLICATION_ERROR with no reason.
handshake_close_frame(app, CloseFrame) ->
    CloseFrame;
handshake_close_frame(_Level, {connection_close, application, _, _, _}) ->
    {connection_close, transport, ?QUIC_APPLICATION_ERROR, 0, <<>>};
handshake_close_frame(_Level, CloseFrame) ->
    CloseFrame.

emit_close_in(app, CloseFrame, State) ->
    send_frame(CloseFrame, State);
emit_close_in(handshake, CloseFrame, State) ->
    send_handshake_packet(quic_frame:encode(CloseFrame), [CloseFrame], State);
emit_close_in(initial, CloseFrame, State) ->
    send_initial_packet(quic_frame:encode(CloseFrame), [CloseFrame], State).

%% Send CONNECTION_CLOSE frame during terminate (best effort)
%% This is called when the process is terminating unexpectedly
send_connection_close(_Reason, #state{app_keys = undefined} = State) ->
    %% No app keys yet, can't send encrypted close frame
    State;
send_connection_close(Reason, State) ->
    CloseFrame =
        case Reason of
            shutdown -> local_close_frame(normal);
            {shutdown, _} -> local_close_frame(normal);
            _ -> local_close_frame(Reason)
        end,
    %% Best effort send - ignore errors since we're terminating anyway.
    %% Return the updated state: it carries the batched close packet, and
    %% the caller must flush that socket_state for the frame to reach the
    %% wire.
    try
        emit_close_at_level(app, CloseFrame, State)
    catch
        _:_ -> State
    end.

%% Send TLS alert as QUIC crypto error and close connection.
%% QUIC crypto errors are 0x100 + TLS alert code (RFC 9001 §4.8).
%% The /2 form defaults the close reason phrase per alert code.
%% Emit a TLS alert and stop. The alert is batched into the state
%% send_tls_alert/2 returns, so that state has to be flushed here:
%% terminate/3 runs with the pre-alert state, and its fallback close is
%% skipped outright while app_keys are undefined, which is exactly when
%% alerts happen. Discarding the returned state left the peer with
%% silence until its idle timeout (issue #227).
%%
%% terminate/3 then flushes its own copy of the socket_state, which is
%% the pre-alert one. Anything batched before the alert therefore goes
%% out twice: once here and once there. Those are duplicate packets with
%% packet numbers the peer has already seen, which it discards, so the
%% cost is a few redundant bytes on a connection that is closing.
-spec alert_and_exit(non_neg_integer(), #state{}, atom()) -> no_return().
alert_and_exit(AlertCode, State, Reason) ->
    Sent = send_tls_alert(AlertCode, State),
    _ = flush_socket_batch(Sent),
    %% The owner need not be linked to or monitoring this process.
    notify_owner({closed, {tls_alert, Reason}}, State),
    ?LOG_DEBUG(
        #{what => tls_alert_sent, reason => Reason, role => (State#state.cfg)#conn_cfg.role},
        ?QUIC_LOG_META
    ),
    exit(alert_exit_reason(AlertCode, Reason)).

%% The peer's input caused every alert but internal_error, so OTP logs
%% no crash report for it.
alert_exit_reason(?TLS_ALERT_INTERNAL_ERROR, Reason) -> {tls_alert, Reason};
alert_exit_reason(_AlertCode, Reason) -> {shutdown, {tls_alert, Reason}}.

%% verify_data is exactly the handshake hash length (RFC 9846 Section 4.5.3).
finished_verify_data(Body, Cipher) ->
    case byte_size(Body) =:= quic_crypto:hash_len(quic_crypto:cipher_to_hash(Cipher)) of
        true -> {ok, Body};
        false -> {error, invalid_finished}
    end.

send_tls_alert(AlertCode, State) ->
    send_tls_alert(AlertCode, default_alert_phrase(AlertCode), State).

%% Emit the alert at the highest available encryption level
%% (app -> handshake -> initial). Pre-handshake negotiation errors
%% (HRR-phase) ship at the Initial level, where only initial_keys
%% exist, instead of being silently dropped.
send_tls_alert(AlertCode, Phrase, State) ->
    ErrorCode = ?QUIC_CRYPTO_ERROR_BASE + AlertCode,
    CloseFrame = {connection_close, transport, ErrorCode, 0, Phrase},
    emit_local_close(app, {tls_alert, AlertCode}, CloseFrame, State).

%% Close with a transport-level error code (RFC 9000 §20.1) at the
%% highest available encryption level. Works before app keys exist
%% (handshake-time errors) unlike the raw stream-path close.
close_with_transport_error(Code, Phrase, State) ->
    close_with_error(app, transport, Code, 0, Phrase, State).

default_alert_phrase(?TLS_ALERT_HANDSHAKE_FAILURE) -> <<"handshake failure">>;
default_alert_phrase(?TLS_ALERT_ILLEGAL_PARAMETER) -> <<"illegal parameter">>;
default_alert_phrase(?TLS_ALERT_UNEXPECTED_MESSAGE) -> <<"unexpected message">>;
default_alert_phrase(?TLS_ALERT_DECRYPT_ERROR) -> <<"decrypt error">>;
default_alert_phrase(?TLS_ALERT_DECODE_ERROR) -> <<"decode error">>;
default_alert_phrase(?TLS_ALERT_PROTOCOL_VERSION) -> <<"protocol version">>;
default_alert_phrase(?TLS_ALERT_INTERNAL_ERROR) -> <<"internal error">>;
default_alert_phrase(?TLS_ALERT_UNKNOWN_PSK_IDENTITY) -> <<"unknown psk identity">>;
default_alert_phrase(?TLS_ALERT_BAD_CERTIFICATE) -> <<"bad certificate">>;
default_alert_phrase(?TLS_ALERT_UNKNOWN_CA) -> <<"unknown ca">>;
default_alert_phrase(?TLS_ALERT_CERTIFICATE_REQUIRED) -> <<"certificate required">>;
default_alert_phrase(?TLS_ALERT_NO_APPLICATION_PROTOCOL) -> <<"no application protocol">>;
default_alert_phrase(_) -> <<"tls alert">>.

%% Normalise the `verify' option to a strict boolean. Accepts the
%% historical booleans as well as ssl-style `verify_peer'/`verify_none'
%% atoms passed through by quic_h3. Unknown values default to verifying.
normalize_verify(true) -> true;
normalize_verify(false) -> false;
normalize_verify(verify_peer) -> true;
normalize_verify(verify_none) -> false;
normalize_verify(none) -> false;
normalize_verify(_) -> true.

%% Verify the server's authentication: the CertificateVerify signature
%% (proof of leaf private-key possession, RFC 9846 Section 4.5.2) always,
%% then, when `verify' is set, the certificate chain and the hostname.
%% `Advance' is the post-message state to return when authentication
%% succeeds; on failure we close from `State' so the catch-all ignores
%% the trailing Finished.
verify_server_authentication(Body, TranscriptHash, Advance, State) ->
    PeerCert = (State#state.hs)#hs.peer_cert,
    case quic_tls:verify_certificate_verify(Body, PeerCert, TranscriptHash, server) of
        true ->
            verify_server_certificate(PeerCert, Advance, State);
        false ->
            ?LOG_DEBUG(#{what => server_cert_verify_failed}, ?QUIC_LOG_META),
            notify_owner({error, {certificate_invalid, bad_signature}}, State),
            notify_owner({closed, {certificate_invalid, bad_signature}}, State),
            send_tls_alert(?TLS_ALERT_DECRYPT_ERROR, State)
    end.

verify_server_certificate(_PeerCert, Advance, #state{cfg = #conn_cfg{verify = false}}) ->
    Advance;
verify_server_certificate(PeerCert, Advance, State) ->
    case
        quic_cert:validate_server(
            PeerCert,
            (State#state.hs)#hs.peer_cert_chain,
            (State#state.cfg)#conn_cfg.cacerts,
            (State#state.hs)#hs.server_name
        )
    of
        ok ->
            Advance;
        {error, Reason} ->
            ?LOG_DEBUG(#{what => server_cert_invalid, reason => Reason}, ?QUIC_LOG_META),
            notify_owner({error, {certificate_invalid, Reason}}, State),
            %% Synchronous close event so callers waiting on
            %% `{closed, _}' fail fast, not after the alert
            %% round-trips through the state machine.
            notify_owner({closed, {certificate_invalid, Reason}}, State),
            send_tls_alert(cert_alert_code(Reason), State)
    end.

%% Reject a client certificate (mutual TLS) the way verify_server_authentication
%% rejects a server one: tell the owner synchronously so a caller waiting on
%% `{closed, _}' fails fast, then send the matching TLS alert.
reject_client_cert(Reason, State) ->
    ?LOG_DEBUG(#{what => client_cert_invalid, reason => Reason}, ?QUIC_LOG_META),
    notify_owner({error, {certificate_invalid, Reason}}, State),
    notify_owner({closed, {certificate_invalid, Reason}}, State),
    send_tls_alert(cert_alert_code(Reason), State).

cert_alert_code(unknown_ca) -> ?TLS_ALERT_UNKNOWN_CA;
cert_alert_code(no_trust_anchors) -> ?TLS_ALERT_UNKNOWN_CA;
cert_alert_code(no_certificate) -> ?TLS_ALERT_CERTIFICATE_REQUIRED;
cert_alert_code({hostname_mismatch, _}) -> ?TLS_ALERT_BAD_CERTIFICATE;
cert_alert_code(_) -> ?TLS_ALERT_BAD_CERTIFICATE.

%%====================================================================
%% Retransmission
%%====================================================================

%% Retransmit frames from lost packets
%% IMPORTANT: Retransmissions must respect congestion control to prevent
%% bytes_in_flight from exceeding cwnd. Packets that can't be sent immediately
%% will be retried on the next PTO timeout or when cwnd allows.
retransmit_lost_packets([], State) ->
    State;
retransmit_lost_packets([#sent_packet{frames = Frames} | Rest], State) ->
    State1 = send_retransmit_frames_cc(repair_frames(Frames, State), State),
    retransmit_lost_packets(Rest, State1).

%% The frames of a lost packet that are still worth sending
%% (RFC 9000 Section 13.3), identical ones once.
repair_frames(Frames, State) ->
    Filtered = filter_reset_stream_at_data(quic_loss:retransmittable_frames(Frames), State),
    lists:uniq([F || F <- Filtered, is_current_limit(F, State)]).

%% Whether a lost or held frame still carries current information
%% (RFC 9000 Section 13.3). A MAX_DATA, MAX_STREAM_DATA or MAX_STREAMS is
%% resent only if no larger value has been sent since, and
%% MAX_STREAM_DATA not once the final size is known.
is_current_limit({max_data, N}, State) ->
    N >= State#state.max_data_local;
is_current_limit({max_streams, bidi, N}, State) ->
    N >= State#state.max_streams_bidi_local;
is_current_limit({max_streams, uni, N}, State) ->
    N >= State#state.max_streams_uni_local;
is_current_limit({max_stream_data, StreamId, N}, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{final_size = undefined, recv_max_data = Max}} -> N >= Max;
        _ -> false
    end;
%% A BLOCKED frame is resent only while still blocked at the limit it
%% carries (RFC 9000 Section 13.3).
is_current_limit({data_blocked, Limit}, State) ->
    Limit =:= State#state.max_data_remote;
is_current_limit({stream_data_blocked, StreamId, Limit}, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_done = false, send_reset_at = undefined, send_max_data = Max}} ->
            Limit =:= Max;
        _ ->
            false
    end;
is_current_limit({streams_blocked, bidi, Limit}, State) ->
    Limit =:= State#state.max_streams_bidi_remote;
is_current_limit({streams_blocked, uni, Limit}, State) ->
    Limit =:= State#state.max_streams_uni_remote;
%% A connection ID the peer has retired is not offered again; the others
%% are resent with the same sequence number (RFC 9000 Section 13.3).
is_current_limit({new_connection_id, Seq, _, _, _}, #state{cid_pool_state = Pool}) ->
    lists:keymember(Seq, #cid_entry.seq_num, quic_cid:local_entries(Pool));
%% Only the RESET_STREAM_AT carrying the current Reliable Size is resent:
%% sending an older one would raise it again
%% (draft-ietf-quic-reliable-stream-reset-11 Section 5.2). A reclaimed
%% stream keeps no record, so its frame is resent unchanged.
is_current_limit({reset_stream_at, StreamId, _, _, Reliable}, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{send_reset_at = Current}} -> Reliable =:= Current;
        error -> true
    end;
%% STOP_SENDING is resent until the receiving part reaches "Data Recvd" or
%% "Reset Recvd" (RFC 9000 Section 13.3), which recv_done marks.
is_current_limit({stop_sending, StreamId, _}, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream_state{recv_done = Done}} -> not Done;
        error -> false
    end;
%% draft-ietf-quic-ack-frequency-14 Section 4: resend only the latest request.
is_current_limit({ack_frequency, Seq, _, _, _}, #state{ack_freq_req = #ack_freq_req{seq = Seq}}) ->
    true;
is_current_limit({ack_frequency, _, _, _, _}, _State) ->
    false;
is_current_limit(_, _State) ->
    true.

%% Lost stream data is not resent once the send side is done: after a
%% RESET_STREAM (RFC 9000 Section 3.1), or with the stream gone. Data
%% beyond ReliableSize for streams with RESET_STREAM_AT is dropped too
%% (draft-ietf-quic-reliable-stream-reset-11 Section 5: SHOULD NOT be retransmitted).
filter_reset_stream_at_data(Frames, #state{streams = Streams}) ->
    lists:filtermap(
        fun(Frame) ->
            case Frame of
                {stream, StreamId, Offset, Data, _Fin} ->
                    case maps:find(StreamId, Streams) of
                        error ->
                            false;
                        {ok, #stream_state{send_done = true}} ->
                            false;
                        {ok, #stream_state{send_reset_at = RS}} when RS =/= undefined ->
                            if
                                %% Entirely beyond the boundary - drop
                                Offset >= RS ->
                                    false;
                                %% Entirely below - retransmit unchanged
                                Offset + byte_size(Data) =< RS ->
                                    {true, Frame};
                                %% Straddles - truncate to the boundary, clear Fin
                                true ->
                                    {true,
                                        {stream, StreamId, Offset,
                                            binary:part(Data, 0, RS - Offset), false}}
                            end;
                        _ ->
                            %% No RESET_STREAM_AT - always retransmit
                            {true, Frame}
                    end;
                _ ->
                    %% Non-stream frames - always retransmit
                    {true, Frame}
            end
        end,
        Frames
    ).

%% Send frames for retransmission with congestion control check
%% Lost frames first sent before the path MTU went down may no longer
%% fit one packet: their stream data is split and the frames spread over
%% as many packets as it takes.
send_retransmit_frames_cc([], State) ->
    State;
send_retransmit_frames_cc(Frames, State) ->
    lists:foldl(
        fun send_retransmit_packet/2,
        State,
        fit_to_mtu(Frames, get_current_mtu(State) - ?RETRANSMIT_OVERHEAD)
    ).

fit_to_mtu(Frames, Budget) ->
    case iolist_size([quic_frame:encode(F) || F <- Frames]) =< Budget of
        true ->
            [Frames];
        false ->
            Split = lists:flatmap(
                fun(F) -> split_stream_frame(Budget - ?MAX_STREAM_FRAME_HEADER, F) end, Frames
            ),
            pack_frames(Split, Budget)
    end.

split_stream_frame(Max, {stream, Id, Offset, Data0, Fin} = Frame) ->
    case iolist_to_binary(Data0) of
        <<Part:Max/binary, Rest/binary>> when Rest =/= <<>> ->
            [
                {stream, Id, Offset, Part, false}
                | split_stream_frame(Max, {stream, Id, Offset + Max, Rest, Fin})
            ];
        _ ->
            [Frame]
    end;
split_stream_frame(_Max, Frame) ->
    [Frame].

%% A loss retransmission waits for the window like any packet; a PTO probe
%% does not (RFC 9002 Sections 7 and 7.5). Frames the window refuses are
%% held: detect_lost_packets/2 already took them out of sent_q, so nothing
%% else would resend them.
send_retransmit_packet(Frames, State) ->
    Payload = iolist_to_binary([quic_frame:encode(F) || F <- Frames]),
    case app_admit(byte_size(Payload), Frames, State) of
        {ok, State1, CCState} ->
            bump(?C_RETRANSMITS, 1, State1),
            send_app_packet_internal(Payload, Frames, State1, CCState);
        {blocked, State1} ->
            ?LOG_DEBUG(
                #{
                    what => retransmit_deferred_by_cc,
                    packet_size => byte_size(Payload) + ?RETRANSMIT_OVERHEAD,
                    cwnd => quic_cc:cwnd(State1#state.cc_state),
                    bytes_in_flight => quic_cc:bytes_in_flight(State1#state.cc_state)
                },
                ?QUIC_LOG_META
            ),
            hold_frames(Frames, State1)
    end.

%% Queue a lost STREAM frame for retransmission. Exempt from flow control and
%% data_sent (those were counted on the original send); bytes/count/version are
%% updated like queue_stream_data/5 so the drain and reclaim-gate scans see it.
%% Front-inserted: retransmits fill receiver-side holes, so they must not sit
%% behind a flow-control-blocked head whose window can only grow once the hole
%% is filled.
enqueue_retransmit_stream(StreamId, Offset, Data, Fin, State) ->
    #state{
        send_queue = PQ,
        streams = Streams,
        send_queue_bytes = QueueBytes,
        send_queue_count = QueueCount,
        send_queue_version = Version
    } = State,
    DataSize = iolist_size(Data),
    Urgency = get_stream_urgency(StreamId, Streams),
    Entry = {retransmit_stream, StreamId, Offset, Data, Fin, DataSize},
    State#state{
        streams = mark_retransmit_queued(StreamId, Streams),
        send_queue = quic_pqueue:in_front(Entry, Urgency, PQ),
        send_queue_bytes = QueueBytes + DataSize,
        send_queue_count = QueueCount + 1,
        send_queue_version = Version + 1
    }.

mark_retransmit_queued(StreamId, Streams) ->
    case Streams of
        #{StreamId := #stream_state{retransmit_queued = false} = Stream} ->
            Streams#{StreamId := Stream#stream_state{retransmit_queued = true}};
        _ ->
            Streams
    end.

%% RFC 9000 Section 13.3: what a late ACK acknowledged is not sent again.
drop_late_acked(_Space, [], Lost, State) ->
    {Lost, State};
drop_late_acked(Space, LateAcked, Lost, #state{loss_state = LossState} = State) ->
    Index = acked_index(LateAcked),
    Strip = fun(Frames) -> drop_acked(Frames, Index) end,
    Stripped = State#state{loss_state = quic_loss:map_frames(Space, Strip, LossState)},
    {
        [P#sent_packet{frames = Strip(Frames)} || #sent_packet{frames = Frames} = P <- Lost],
        drop_queued(Space, Index, Stripped)
    }.

drop_queued(app, Index, State) ->
    drop_acked_from_ctrl_queue(Index, drop_acked_from_send_queue(Index, State));
drop_queued(Space, Index, State) ->
    drop_acked_from_pending_hs(Space, Index, State).

%% Acknowledged STREAM and CRYPTO ranges, merged, FINs and control frames.
acked_index(FrameLists) ->
    Index = lists:foldl(fun index_acked/2, #{}, lists:append(FrameLists)),
    maps:map(
        fun
            ({fin, _}, End) -> End;
            (ctrl, Frames) -> Frames;
            (_Key, Ranges) -> merge_ranges(lists:sort(Ranges))
        end,
        Index
    ).

index_acked({stream, StreamId, Offset, Data, Fin}, Acc) ->
    End = Offset + iolist_size(Data),
    Acc1 = add_range({stream, StreamId}, Offset, End, Acc),
    case Fin of
        true -> Acc1#{{fin, StreamId} => End};
        false -> Acc1
    end;
index_acked({crypto, Offset, Data}, Acc) ->
    add_range(crypto, Offset, Offset + iolist_size(Data), Acc);
index_acked(Frame, Acc) ->
    maps:update_with(ctrl, fun(Frames) -> [Frame | Frames] end, [Frame], Acc).

add_range(_Key, Offset, Offset, Acc) ->
    Acc;
add_range(Key, Offset, End, Acc) ->
    maps:update_with(Key, fun(Ranges) -> [{Offset, End} | Ranges] end, [{Offset, End}], Acc).

merge_ranges([{S1, E1}, {S2, E2} | Rest]) when S2 =< E1 ->
    merge_ranges([{S1, max(E1, E2)} | Rest]);
merge_ranges([Range | Rest]) ->
    [Range | merge_ranges(Rest)];
merge_ranges([]) ->
    [].

%% Frames less what Index covers; an owed FIN stays on the piece ending at it.
drop_acked(Frames, Index) ->
    case lists:any(fun(Frame) -> touches(Frame, Index) end, Frames) of
        true -> lists:flatmap(fun(Frame) -> drop_acked_frame(Frame, Index) end, Frames);
        false -> Frames
    end.

%% Whether Index may cover part of Frame; the rest are left as they are.
touches({stream, StreamId, _, _, _}, Index) ->
    maps:is_key({stream, StreamId}, Index) orelse maps:is_key({fin, StreamId}, Index);
touches({crypto, _, _}, Index) ->
    maps:is_key(crypto, Index);
touches(Frame, #{ctrl := Acked}) ->
    lists:member(Frame, Acked);
touches(_Frame, _Index) ->
    false.

drop_acked_frame({stream, StreamId, Offset, Data, Fin} = Frame, Index) ->
    End = Offset + iolist_size(Data),
    FinOwed = Fin andalso not maps:is_key({fin, StreamId}, Index),
    case uncovered(Offset, End, maps:get({stream, StreamId}, Index, [])) of
        [{Offset, End}] when FinOwed =:= Fin ->
            [Frame];
        Pieces ->
            Parts = [
                {stream, StreamId, S, slice(Data, S - Offset, E - S), FinOwed andalso E =:= End}
             || {S, E} <- Pieces
            ],
            case FinOwed andalso not lists:keymember(End, 2, Pieces) of
                true -> Parts ++ [{stream, StreamId, End, <<>>, true}];
                false -> Parts
            end
    end;
drop_acked_frame({crypto, Offset, Data} = Frame, Index) ->
    End = Offset + iolist_size(Data),
    case uncovered(Offset, End, maps:get(crypto, Index, [])) of
        [{Offset, End}] -> [Frame];
        Pieces -> [{crypto, S, slice(Data, S - Offset, E - S)} || {S, E} <- Pieces]
    end;
drop_acked_frame(Frame, #{ctrl := Acked}) ->
    case lists:member(Frame, Acked) of
        true -> [];
        false -> [Frame]
    end;
drop_acked_frame(Frame, _Index) ->
    [Frame].

%% The parts of [Start, End) outside the sorted, merged Ranges.
uncovered(Start, End, _Ranges) when Start >= End ->
    [];
uncovered(Start, End, []) ->
    [{Start, End}];
uncovered(Start, End, [{_, E} | Rest]) when E =< Start ->
    uncovered(Start, End, Rest);
uncovered(Start, End, [{S, _} | _]) when S >= End ->
    [{Start, End}];
uncovered(Start, End, [{S, E} | Rest]) when S > Start ->
    [{Start, S} | uncovered(E, End, Rest)];
uncovered(_Start, End, [{_, E} | Rest]) ->
    uncovered(E, End, Rest).

slice(Data, Pos, Len) ->
    binary:part(iolist_to_binary(Data), Pos, Len).

%% New data waiting in send_waiting was never sent, so never acknowledged.
drop_acked_from_send_queue(Index, #state{send_queue = PQ} = State) ->
    {Buckets, Bytes, Count} = lists:foldl(
        fun(I, {Acc, B, C}) ->
            {Q, DB, DC} = drop_acked_bucket(element(I, PQ), Index),
            {[Q | Acc], B + DB, C + DC}
        end,
        {[], 0, 0},
        lists:seq(1, 8)
    ),
    State#state{
        send_queue = list_to_tuple(lists:reverse(Buckets)),
        send_queue_bytes = max(0, State#state.send_queue_bytes - Bytes),
        send_queue_count = max(0, State#state.send_queue_count - Count),
        send_queue_version = State#state.send_queue_version + 1
    }.

drop_acked_bucket(Q, Index) ->
    case queue:any(fun(Entry) -> acked_retransmit(Entry, Index) end, Q) of
        false ->
            {Q, 0, 0};
        true ->
            lists:foldl(
                fun(Entry, {QAcc, DB, DC}) ->
                    case acked_retransmit(Entry, Index) of
                        false ->
                            {queue:in(Entry, QAcc), DB, DC};
                        true ->
                            {retransmit_stream, StreamId, Offset, Data, Fin, Size} = Entry,
                            Kept = [
                                {retransmit_stream, StreamId, O, D, F, iolist_size(D)}
                             || {stream, _, O, D, F} <- drop_acked_frame(
                                    {stream, StreamId, Offset, Data, Fin}, Index
                                )
                            ],
                            {
                                lists:foldl(fun queue:in/2, QAcc, Kept),
                                DB + Size - lists:sum([element(6, K) || K <- Kept]),
                                DC + 1 - length(Kept)
                            }
                    end
                end,
                {queue:new(), 0, 0},
                queue:to_list(Q)
            )
    end.

acked_retransmit({retransmit_stream, StreamId, _, _, _, _}, Index) ->
    maps:is_key({stream, StreamId}, Index) orelse maps:is_key({fin, StreamId}, Index);
acked_retransmit(_Entry, _Index) ->
    false.

drop_acked_from_ctrl_queue(_Index, #state{ctrl_queue = {0, _}} = State) ->
    State;
drop_acked_from_ctrl_queue(Index, #state{ctrl_queue = {_, Q}} = State) ->
    Kept = drop_acked(queue:to_list(Q), Index),
    State#state{ctrl_queue = {length(Kept), queue:from_list(Kept)}}.

%% A held packet is already encoded: it goes once all it repairs is acked.
drop_acked_from_pending_hs(Space, Index, #state{hs = HS} = State) ->
    #hs{pending_hs = Pending, pending_hs_bytes = Bytes} = HS,
    Queued = queue:to_list(maps:get(Space, Pending, queue:new())),
    {Dropped, Kept} = lists:partition(
        fun({_Payload, Frames}) -> fully_acked(Frames, Index) end, Queued
    ),
    Held = maps:get(Space, Bytes, 0) - lists:sum([iolist_size(P) || {P, _} <- Dropped]),
    State#state{
        hs = HS#hs{
            pending_hs = Pending#{Space => queue:from_list(Kept)},
            pending_hs_bytes = Bytes#{Space => max(0, Held)}
        }
    }.

fully_acked(Frames, Index) ->
    Repair = quic_loss:retransmittable_frames(Frames),
    (Repair =/= []) andalso (drop_acked(Repair, Index) =:= []).

%% A stream parked for its FIN or RESET_STREAM_AT reclaim is finished by the
%% ACK that covers the last of its data, so an ACK looks again only at the
%% parked streams it carries data of. One that has none of its data acked
%% keeps its answer, however deep the send queue is.
complete_parked(
    _Acked, _LateAcked, #state{pending_fin_reclaim = F, pending_send_reset_at = R} = State
) when
    map_size(F) =:= 0, map_size(R) =:= 0
->
    State;
complete_parked(
    Acked, LateAcked, #state{pending_fin_reclaim = F, pending_send_reset_at = R} = State
) ->
    Parked = fun(Sid) -> is_map_key(Sid, F) orelse is_map_key(Sid, R) end,
    Touched = lists:usort(
        [
            Sid
         || #sent_packet{frames = Fs} <- Acked, {stream, Sid, _, _, _} <- Fs, Parked(Sid)
        ] ++ [Sid || Fs <- LateAcked, {stream, Sid, _, _, _} <- Fs, Parked(Sid)]
    ),
    complete_fin_reclaims(Touched, complete_send_reset_at(Touched, State)).

%% Drain pending local reset-at streams whose data below ReliableSize is now
%% fully acked (no longer queued or in flight), completing the reclaim.
complete_send_reset_at(#state{pending_send_reset_at = P} = State) ->
    complete_send_reset_at(maps:keys(P), State).

complete_send_reset_at(StreamIds, State) ->
    lists:foldl(
        fun(StreamId, Acc) ->
            case Acc#state.pending_send_reset_at of
                #{StreamId := RS} -> finish_unless_pending(StreamId, RS, Acc);
                _ -> Acc
            end
        end,
        State,
        StreamIds
    ).

finish_unless_pending(StreamId, Limit, State) ->
    case send_pending(StreamId, Limit, State) of
        true -> State;
        false -> mark_send_done_and_reclaim(StreamId, State)
    end.

%% Handle PTO timeout - send probe packet
%% The drain-path counterpart of do_send_data's inline FIN bookkeeping.
%% send_done is deliberately not set: that happens when the FIN is acked.
mark_fin_sent(StreamId, State) ->
    case maps:find(StreamId, State#state.streams) of
        {ok, S} ->
            State#state{
                streams = maps:put(
                    StreamId,
                    S#stream_state{send_fin = true},
                    State#state.streams
                )
            };
        error ->
            State
    end.

%% The peer acked a FIN-bearing STREAM frame. The send side is done once
%% nothing below the final offset remains queued or in flight; otherwise
%% park it for complete_fin_reclaims/1 to finish on a later ack.
settle_fin_ack(StreamId, State) ->
    case maps:find(StreamId, State#state.streams) of
        {ok, #stream_state{send_done = true}} ->
            State;
        {ok, #stream_state{send_offset = Final}} ->
            case send_pending(StreamId, Final, State) of
                false ->
                    mark_send_done_and_reclaim(StreamId, State);
                true ->
                    State#state{
                        pending_fin_reclaim =
                            maps:put(StreamId, Final, State#state.pending_fin_reclaim)
                    }
            end;
        error ->
            State
    end.

%% Finish parked FIN reclaims whose remaining bytes are now acked.
complete_fin_reclaims(#state{pending_fin_reclaim = P} = State) ->
    complete_fin_reclaims(maps:keys(P), State).

complete_fin_reclaims(StreamIds, State) ->
    lists:foldl(
        fun(StreamId, Acc) ->
            case Acc#state.pending_fin_reclaim of
                #{StreamId := Final} -> finish_unless_pending(StreamId, Final, Acc);
                _ -> Acc
            end
        end,
        State,
        StreamIds
    ).

%% The deadline was a time threshold, not a probe: those packets are
%% presumed lost, so declare them and let the same consequences follow as
%% when an acknowledgement declares one. The probe backoff is untouched,
%% because nothing was probed.
handle_loss_timeout(#state{loss_state = LossState, pto_space = Space} = State) ->
    LargestAcked = quic_loss:largest_acked(LossState, Space),
    {NewLossState, Lost} = quic_loss:detect_lost_packets(Space, LossState, LargestAcked),
    State1 = State#state{loss_state = NewLossState},
    State2 = send_held(apply_lost_packets(Space, Lost, State1)),
    flush_event(State2#state{pto_dirty = true}, event).

%% The congestion response, the retransmission and the qlog record that
%% follow a loss, wherever it was declared.
apply_lost_packets(_Space, [], State) ->
    State;
apply_lost_packets(Space, Lost, #state{cc_state = CCState, loss_state = LossState} = State) ->
    bump_packets_lost(Lost, State),
    %% Only in-flight losses count and set the congestion event (RFC 9002 Appendix B.8).
    InFlight = [P || #sent_packet{in_flight = true} = P <- Lost],
    LostBytes = lists:sum([Sz || #sent_packet{size = Sz} <- InFlight]),
    LargestLostSentTime =
        case InFlight of
            [] -> undefined;
            _ -> lists:max([TS || #sent_packet{time_sent = TS} <- InFlight])
        end,
    {NewCC, Persistent} = cc_after_loss(
        Space, CCState, LostBytes, LargestLostSentTime, Lost, LossState
    ),
    lists:foreach(
        fun(#sent_packet{pn = LostPN}) ->
            ?QLOG_EMIT_PACKET_LOST((State#state.cfg)#conn_cfg.qlog_ctx, #{
                packet_number => LostPN, reason => timeout
            })
        end,
        Lost
    ),
    retransmit_for_space(Space, Lost, State#state{
        cc_state = NewCC, loss_state = after_persistent_congestion(Persistent, LossState)
    }).

retransmit_for_space(app, Lost, State) -> retransmit_lost_packets(Lost, State);
retransmit_for_space(Space, Lost, State) -> retransmit_lost_handshake(Space, Lost, State).

handle_pto_timeout(#state{loss_state = LossState, pto_space = Space} = State) ->
    %% Increment PTO count
    NewLossState = quic_loss:on_pto_expired(LossState),
    State1 = State#state{loss_state = NewLossState},

    %% The probe goes out in the space the timer was armed for, with its
    %% Initial or Handshake counterpart (probe_spaces/2). Application data
    %% is never added to a handshake probe or the other way round: before
    %% confirmation the peer could not decrypt it. RFC 9002 Section 7
    %% exempts it from the congestion window, which is what stops a
    %% blocked connection deadlocking on its own.
    {ProbeSpace, State1a} = probe_space(Space, State1),
    Probing = coalescing_pass(
        fun(S) ->
            second_probe(
                ProbeSpace, S, lists:foldl(fun send_probe_packet/2, S, probe_spaces(ProbeSpace, S))
            )
        end,
        State1a#state{hs = (State1a#state.hs)#hs{hs_probe = true}}
    ),
    State2 = Probing#state{hs = (Probing#state.hs)#hs{hs_probe = false}},
    %% Every parked stream, not only those an ACK names: a probe timeout
    %% is rare, and this finishes one no ACK will name again.
    State2b = complete_fin_reclaims(complete_send_reset_at(State2)),

    %% Flush immediately - probe packets and timers must not be batched
    State3 = flush_event(State2b, event),

    %% Set new PTO timer
    set_pto_timer(State3).

%% RFC 9002 Section 6.2.4: Initial and Handshake probes are coalesced.
%% Both spaces share one backoff, so probing only the space whose
%% deadline came first would leave each probed at every other expiry.
%% Initial goes first, as a coalesced datagram requires.
probe_spaces(initial, State) ->
    [initial | outstanding_space(handshake, State)];
probe_spaces(handshake, State) ->
    outstanding_space(initial, State) ++ [handshake];
probe_spaces(Space, _State) ->
    [Space].

outstanding_space(Space, State) ->
    case get_oldest_unacked_frames(Space, State) of
        {ok, _} -> [Space];
        none -> []
    end.

%% RFC 9002 Section 6.2.2.1: a client with Handshake keys probes with a
%% Handshake packet, and sending one discards its Initial keys (RFC 9001
%% Section 4.9.1).
probe_space(
    initial, #state{cfg = #conn_cfg{role = client}, hs = #hs{handshake_keys = Keys}} = State
) when Keys =/= undefined ->
    {handshake, discard_initial(State)};
probe_space(Space, State) ->
    {Space, State}.

%% Send a probe packet for PTO, exempt from the congestion window (RFC 9002
%% Section 7.5).
%% App-space PTO can fire before 1-RTT keys exist when tracked 0-RTT
%% packets are outstanding. Handshake-space recovery drives progress
%% until the keys arrive; sending nothing here avoids building an app
%% packet without keys.
send_probe_packet(app, #state{app_keys = undefined} = State) ->
    State;
send_probe_packet(app, State) ->
    {Oldest, Held} = app_probe_frames(State),
    send_app_probe(Oldest, Held, State#state{ctrl_queue = {0, queue:new()}});
send_probe_packet(Space, State) ->
    %% A handshake probe sends the first packet the window held back at that
    %% level, else replays the oldest CRYPTO, else a PING, which is what
    %% the anti-deadlock timer arms for.
    case send_pending_hs_probe(Space, State) of
        {sent, State1} ->
            State1;
        none ->
            case get_oldest_unacked_frames(Space, State) of
                {ok, Frames} ->
                    lists:foldl(fun(F, Acc) -> send_at_level(Space, F, Acc) end, State, Frames);
                none ->
                    send_at_level(Space, ping, State)
            end
    end.

%% What an application probe has to send: the oldest unacknowledged frames
%% and the control frames the window held back.
app_probe_frames(#state{ctrl_queue = {_, Q}} = State) ->
    Oldest =
        case get_oldest_unacked_frames(app, State) of
            {ok, Frames} -> lists:uniq([F || F <- Frames, is_current_limit(F, State)]);
            none -> []
        end,
    {Oldest, [F || F <- queue:to_list(Q), is_current_limit(F, State)]}.

%% RFC 9002 Section 6.2.4: an endpoint MAY send up to two datagrams on a
%% PTO, so that one lost datagram does not cost another PTO. The second is
%% a PING, a second chance at an acknowledgement, exempt from the congestion
%% window like the first (Section 7.5). There is none when the first was a
%% PING, which goes out "in a single packet", when it took two packets, or
%% when the peer's unvalidated address has no budget left (RFC 9000
%% Section 8.1). The handshake spaces keep one probe each, coalesced.
second_probe(app, #state{pn_app = #pn_space{next_pn = PN}} = Before, State) ->
    OnePacket = (State#state.pn_app)#pn_space.next_pn =:= PN + 1,
    case OnePacket andalso app_probe_frames(Before) =/= {[], []} of
        true ->
            case amplification_blocked(State) of
                true -> State;
                false -> send_app_probe([], [], State)
            end;
        false ->
            State
    end;
second_probe(_Space, _Before, State) ->
    State.

%% RFC 9002 Section 6.2.4: the probe carries the oldest unacknowledged
%% frames and as many held control frames as fit beside them, or a PING
%% when there is nothing else; the control frames left over stay held.
send_app_probe([], [], State) ->
    send_app_packet_internal(quic_frame:encode(ping), [ping], State);
send_app_probe(Oldest, Held, State) ->
    Budget = get_current_mtu(State) - ?RETRANSMIT_OVERHEAD,
    {Probes, Left} = probe_packets(Oldest, Held, Budget),
    case lists:foldl(fun send_retransmit_packet/2, State, Probes) of
        #state{close_reason = undefined, ctrl_queue = {N, Q}} = State1 ->
            State1#state{ctrl_queue = {N + length(Left), queue:join(Q, queue:from_list(Left))}};
        State1 ->
            State1
    end.

probe_packets([], [First | Held], Budget) ->
    {Fit, Left} = take_fitting(Held, Budget - frames_size([First]), []),
    {[lists:uniq([First | Fit])], Left};
probe_packets(Oldest, Held, Budget) ->
    Packets = fit_to_mtu(Oldest, Budget),
    {Init, [Last]} = lists:split(length(Packets) - 1, Packets),
    {Fit, Left} = take_fitting(Held, Budget - frames_size(Last), []),
    {Init ++ [lists:uniq(Last ++ Fit)], Left}.

%% The frames from the head of the list that fit in Room bytes, in order.
take_fitting([F | Rest] = Frames, Room, Acc) ->
    case frames_size([F]) of
        Size when Size =< Room -> take_fitting(Rest, Room - Size, [F | Acc]);
        _ -> {lists:reverse(Acc), Frames}
    end;
take_fitting([], _Room, Acc) ->
    {lists:reverse(Acc), []}.

frames_size(Frames) ->
    iolist_size([quic_frame:encode(F) || F <- Frames]).

%% The first handshake packet the window held back at Space, sent as the
%% probe.
send_pending_hs_probe(
    Space, #state{hs = #hs{pending_hs = Pending, pending_hs_bytes = Bytes}} = State
) ->
    case queue:out(maps:get(Space, Pending, queue:new())) of
        {empty, _} ->
            none;
        {{value, {Payload, Frames}}, Rest} ->
            Held = max(0, maps:get(Space, Bytes, 0) - iolist_size(Payload)),
            State1 = State#state{
                hs = (State#state.hs)#hs{
                    pending_hs = Pending#{Space => queue:new()},
                    pending_hs_bytes = Bytes#{Space => Held}
                }
            },
            State2 = send_at_level(Space, Payload, Frames, State1),
            {sent, restore_pending_hs_probe(Space, next_hs_pn(Space, State), Rest, State, State2)}
    end.

%% A refused probe from the queue was never sent, so nothing else would
%% resend it: it goes back to the head of the queue (RFC 9000 Section 13.3).
%% When the probe sent a split prefix and queued the tail, keep that tail
%% ahead of the untouched rest of the queue.
restore_pending_hs_probe(
    Space, PN, Rest, #state{hs = #hs{pending_hs = Pending, pending_hs_bytes = Bytes}}, S
) ->
    #state{hs = #hs{pending_hs = Pending1, pending_hs_bytes = Bytes1} = HS} = S,
    case next_hs_pn(Space, S) of
        PN ->
            S#state{
                hs = HS#hs{
                    pending_hs = Pending1#{Space => maps:get(Space, Pending)},
                    pending_hs_bytes = Bytes1#{Space => maps:get(Space, Bytes, 0)}
                }
            };
        _ ->
            Requeued = maps:get(Space, Pending1, queue:new()),
            S#state{
                hs = HS#hs{
                    pending_hs = Pending1#{Space => queue:join(Requeued, Rest)}
                }
            }
    end.

next_hs_pn(initial, #state{hs = #hs{pn_initial = #pn_space{next_pn = PN}}}) -> PN;
next_hs_pn(handshake, #state{hs = #hs{pn_handshake = #pn_space{next_pn = PN}}}) -> PN.

%% Get frames from the oldest unacked packet for probe retransmission
%% Uses cached oldest_unacked from loss_state for O(1) lookup
get_oldest_unacked_frames(Space, #state{loss_state = LossState} = State) ->
    case quic_loss:oldest_unacked(Space, LossState) of
        none ->
            none;
        {ok, #sent_packet{frames = Frames}} ->
            RetransmitFrames = filter_reset_stream_at_data(
                quic_loss:retransmittable_frames(Frames), State
            ),
            case RetransmitFrames of
                [] -> none;
                _ -> {ok, RetransmitFrames}
            end
    end.

%% Keep-alive PING. One the window refuses is dropped: bytes are in flight,
%% so the connection is not idle.
send_keep_alive_ping(#state{app_keys = undefined} = State) ->
    State;
send_keep_alive_ping(State) ->
    Payload = quic_frame:encode(ping),
    case app_admit(byte_size(Payload), [ping], State) of
        {ok, State1, CCState} -> send_app_packet_internal(Payload, [ping], State1, CCState);
        {blocked, State1} -> State1
    end.

%%====================================================================
%% PTO Timer Management
%%====================================================================

%% Set PTO timer based on current loss state
%% Uses unique reference in message to detect stale timer events.
%% Skips the cancel + reschedule cycle when the timer is already armed
%% and the new deadline is within ?PTO_RESET_TOLERANCE_MS of the existing
%% one; this eliminates most per-ACK timer churn in steady-state bulk
%% transfers where bytes_in_flight and smoothed RTT are stable.
%% Lazy re-arm: a send or ACK moves the deadline later, and the armed
%% timer is left alone; when it fires early the handler re-arms for the
%% remainder. Only a deadline that moved earlier by more than the
%% tolerance costs a cancel. Bulk transfers touched the PTO on every
%% packet, and cancel_timer + send_after per packet was a measurable
%% share of the server receive path on small hosts.
set_pto_timer(State) ->
    {Timer, ArmedAt, ScheduledAt, Space, Kind} = pto_plan(State),
    State#state{
        pto_timer = Timer,
        pto_armed_at = ArmedAt,
        pto_scheduled_at = ScheduledAt,
        pto_space = Space,
        pto_kind = Kind,
        pto_dirty = false
    }.

%% The PTO fields set_pto_timer/1 stores, cancelling or arming the timer
%% as needed: {Timer, ArmedAt, ScheduledAt, Space, Kind}. A drained
%% flight leaves an armed timer alone: its fire finds nothing to probe
%% (RFC 9002 Appendix A.8), and the next flight reuses it.
pto_plan(
    #state{
        loss_state = LossState,
        pto_timer = OldTimer,
        pto_armed_at = ArmedAt,
        pto_space = OldSpace,
        pto_kind = OldKind
    } = State
) ->
    Now = erlang:monotonic_time(millisecond),
    %% RFC 9002 Appendix A.8. A server over its anti-amplification budget
    %% cannot send anything, so it arms nothing; the client is the one
    %% that has to keep probing to unblock it.
    %% RFC 9002 Appendix A.8 in order: a time-threshold loss deadline
    %% takes precedence over a probe, because those packets are already
    %% presumed lost and there is nothing to probe for.
    Selected =
        case {quic_loss:get_loss_time_and_space(LossState), amplification_blocked(State)} of
            {{LossAt, LossSpace}, _} -> {loss, LossAt, LossSpace};
            {none, true} -> none;
            {none, false} -> pto_selection(LossState, Now, State)
        end,
    case Selected of
        {Kind, Deadline, Space} ->
            PTO = max(0, Deadline - Now),
            Same = (Space =:= OldSpace) andalso (Kind =:= OldKind),
            case
                OldTimer =/= undefined andalso Same andalso
                    Deadline + ?PTO_RESET_TOLERANCE_MS >= ArmedAt
            of
                true ->
                    {OldTimer, ArmedAt, Deadline, OldSpace, OldKind};
                false ->
                    cancel_timer(OldTimer),
                    {Ref, NewArmedAt} = start_pto_timer(PTO),
                    {Ref, NewArmedAt, Deadline, Space, Kind}
            end;
        none ->
            {OldTimer, ArmedAt, undefined, OldSpace, OldKind}
    end.

pto_selection(LossState, Now, State) ->
    case quic_loss:get_pto_time_and_space(LossState, Now, handshake_status(State)) of
        {Deadline, Space} -> {pto, Deadline, Space};
        none -> none
    end.

%% A server has to stop at three times what it has received from an
%% unvalidated address (RFC 9000 Section 8.1), and is as good as stopped
%% once a probe has been refused for lack of room.
amplification_blocked(
    #state{cfg = #conn_cfg{role = server}, hs = #hs{address_validated = false}} = State
) ->
    (State#state.hs)#hs.amp_probe_blocked orelse
        (State#state.hs)#hs.amp_tx >= 3 * (State#state.hs)#hs.amp_rx;
amplification_blocked(_State) ->
    false.

%% What Appendix A.8 needs that the loss state cannot hold. A server's
%% peer validates its address implicitly, so the predicate is constant
%% there; a client learns it from a Handshake acknowledgement or from
%% confirmation.
handshake_status(#state{cfg = #conn_cfg{role = server}}) ->
    #handshake_status{has_handshake_keys = true, peer_completed_address_validation = true};
handshake_status(#state{loss_state = LossState, hs = #hs{handshake_keys = HSKeys}} = State) ->
    #handshake_status{
        has_handshake_keys = HSKeys =/= undefined,
        peer_completed_address_validation =
            (State#state.hs)#hs.handshake_ack_received orelse
                quic_loss:handshake_confirmed(LossState)
    }.

%% RFC 9002 Section 6.2.1: a client unsure the server has validated its
%% address keeps its PTO backoff across acknowledgements. A Handshake
%% acknowledgement is itself that assurance.
keep_unvalidated_backoff(initial, Before, After, #state{cfg = #conn_cfg{role = client}} = State) ->
    case (handshake_status(State))#handshake_status.peer_completed_address_validation of
        true -> After;
        false -> quic_loss:keep_pto_backoff(Before, After)
    end;
keep_unvalidated_backoff(_Level, _Before, After, _State) ->
    After.

arm_pto_timer(Delay, State) ->
    {Ref, ArmedAt} = start_pto_timer(Delay),
    State#state{pto_timer = Ref, pto_armed_at = ArmedAt}.

%% A doubled PTO can pass the longest timer the runtime arms; the timer
%% fires then and is re-armed for the rest (pto_due/1).
start_pto_timer(Delay) ->
    Ref = erlang:start_timer(min(Delay, ?MAX_TIMER_MS), self(), pto_timeout),
    {Ref, erlang:monotonic_time(millisecond) + Delay}.

%% What a firing PTO timer should do: nothing (flight drained since it
%% was armed), wait the remainder (deadline moved later), or probe.
pto_due(#state{pto_scheduled_at = undefined}) ->
    idle;
pto_due(#state{pto_scheduled_at = Deadline}) ->
    Now = erlang:monotonic_time(millisecond),
    case Deadline - Now > ?PTO_RESET_TOLERANCE_MS of
        true -> {later, Deadline - Now};
        false -> due
    end.

%% Helper to cancel a timer reference
cancel_timer(undefined) -> ok;
cancel_timer(Ref) -> erlang:cancel_timer(Ref, [{async, true}, {info, false}]).

%% One-shot connection timer keyed by its timeout message. The returned
%% reference is both the handle for cancel_timer/1 and the ref the
%% {timeout, Ref, Message} event carries.
start_timer(Delay, Message) -> erlang:start_timer(Delay, self(), Message).

%% Handle pacing timeout - drain queued data
%% Note: pacing_timer is already set to undefined by the handler before calling this
%% Fast path: send_queue_count == 0 implies queue is empty, avoiding the
%% search for the next entry. Byte count is NOT safe here
%% because zero-byte FIN-only entries can sit in the queue with bytes=0.
handle_pacing_timeout(State0) ->
    %% Handshake packets the pacer refused are not in the application
    %% send queue, so they are drained before the fast path that looks
    %% only at that queue.
    State = flush_ctrl_queue(drain_pending_hs(State0#state{burst_sent = 0})),
    ?LOG_DEBUG(
        #{what => pacing_timeout_fired, queue_empty => (State#state.send_queue_count =:= 0)},
        ?QUIC_LOG_META
    ),
    Processed =
        case State#state.send_queue_count of
            0 -> State;
            _ -> maybe_reschedule_pacing(process_send_queue(State))
        end,
    flush_event(Processed, event).

%% Check if we need to reschedule pacing timer after processing queue
maybe_reschedule_pacing(
    #state{cc_state = CCState, cfg = #conn_cfg{pacing_enabled = true}} = State
) ->
    case next_to_send(State) of
        empty ->
            State;
        _Entry ->
            %% Check if pacing would block the next send
            MaxChunkSize = get_max_stream_data_per_packet(State),
            PacketSize = MaxChunkSize + ?PACKET_OVERHEAD,
            case quic_cc:can_send(CCState, PacketSize) of
                true ->
                    %% Cwnd allows, check pacing
                    case quic_cc:pacing_allows(CCState, PacketSize) of
                        true ->
                            %% Can send now - no timer needed
                            State;
                        false ->
                            %% Pacing blocked - set timer
                            Delay = quic_cc:pacing_delay(CCState, PacketSize),
                            maybe_set_pacing_timer(Delay, State)
                    end;
                false ->
                    %% Cwnd blocked - no pacing timer needed
                    State
            end
    end;
maybe_reschedule_pacing(State) ->
    State.

%%====================================================================
%% Idle Timer Management (RFC 9000 §10.1)
%%====================================================================

%% Set idle timer based on idle_timeout configuration
%% Uses unique reference in message to detect stale timer events
set_idle_timer(State) ->
    set_idle_timer(idle_timeout(State), State).

set_idle_timer(infinity, State) ->
    State#state{idle_timer = undefined};
set_idle_timer(Timeout, #state{idle_timer = OldTimer, last_activity = LastActivity} = State) ->
    cancel_timer(OldTimer),
    %% Lazy re-arm: fire when the connection would actually be idle for
    %% Timeout, measured from last_activity. At the initial arm
    %% last_activity = Now, so this is the full timeout; a spurious-fire
    %% re-arm is the remaining time, not a fresh full timeout.
    Now = erlang:monotonic_time(millisecond),
    Delay = max(0, (LastActivity + Timeout) - Now),
    Ref = erlang:start_timer(Delay, self(), idle_timeout),
    State#state{idle_timer = Ref}.

%% RFC 9000 Section 10.1: the smaller of the two advertised timeouts, 0
%% meaning none, and no less than three PTOs. The PTO is taken without
%% backoff, or probing a dead path would keep pushing the timeout out.
idle_timeout(#state{cfg = #conn_cfg{idle_timeout = Local}, transport_params = TP} = State) ->
    case advertised_idle_timeout(Local, maps:get(max_idle_timeout, TP, 0)) of
        0 -> infinity;
        Timeout -> max(Timeout, 3 * quic_loss:persistent_congestion_pto(State#state.loss_state))
    end.

idle_expired(State) ->
    case idle_timeout(State) of
        infinity -> false;
        Timeout -> (erlang:monotonic_time(millisecond) - State#state.last_activity) >= Timeout
    end.

%% The handshake must complete within the idle timeout from its start, or
%% the disconnect timeout when there is no idle timeout.
handshake_deadline(#state{cfg = #conn_cfg{disconnect_timeout = DT}} = State) ->
    case idle_timeout(State) of
        infinity -> DT;
        Timeout -> Timeout
    end.

handshake_deadline_action(State) ->
    {{timeout, handshake_deadline}, handshake_deadline(State), expired}.

advertised_idle_timeout(0, Peer) -> Peer;
advertised_idle_timeout(Local, 0) -> Local;
advertised_idle_timeout(Local, Peer) -> min(Local, Peer).

%%====================================================================
%% Keep-Alive Timer Management (RFC 9000 - PING frames), and local
%% address lookup, which shares this region without belonging to it
%%====================================================================

%% Calculate keep-alive interval from options and idle timeout
%% Default: disabled (opt-in to preserve idle_timeout semantics)
%% Set to 'auto' for half of idle timeout, or specify explicit interval
%% Query the local address for either a gen_udp port or an OTP
%% socket handle ({'$socket', Ref}). inet:sockname/1 only accepts
%% the gen_udp port shape, socket:sockname/1 the other. Returns
%% undefined if neither succeeds.
%% The address the connection sends from now. Read from the socket, since
%% a migration rebinds it and an OTP socket binds on its first send; the
%% address seen at connect time answers when the socket cannot.
current_sockname(#state{socket = Socket, cfg = #conn_cfg{local_addr = Initial}}) ->
    case query_local_addr(Socket) of
        {_, Port} = Addr when Port =/= 0 -> Addr;
        _ -> Initial
    end.

query_local_addr(Ref) when is_reference(Ref) ->
    %% Adapter backend: no real socket, no kernel-known sockname.
    undefined;
query_local_addr({'$socket', _} = Socket) ->
    case socket:sockname(Socket) of
        {ok, #{addr := IP, port := Port}} -> {IP, Port};
        {error, _} -> undefined
    end;
query_local_addr(Socket) ->
    case inet:sockname(Socket) of
        {ok, Sockname} -> Sockname;
        {error, _} -> undefined
    end.

disconnect_timeout_expired(#state{cfg = #conn_cfg{disconnect_timeout = infinity}}) ->
    false;
disconnect_timeout_expired(#state{loss_state = LossState, cfg = #conn_cfg{disconnect_timeout = DT}}) ->
    quic_loss:bytes_in_flight(LossState) > 0 andalso
        case quic_loss:last_progress(LossState) of
            undefined ->
                false;
            T ->
                erlang:monotonic_time(millisecond) - T >= DT
        end.

%% The deadline passed with no ACK. The last probe may predate a network
%% that has just come back, and backoff can put the next one seconds away,
%% so send one now and give it one un-backed-off PTO to be acknowledged,
%% and never less than ?DISCONNECT_GRACE_MS: a path that has just come back
%% (a new NAT mapping, a link rejoining) is often slower than the RTT says.
disconnect_deadline(#state{loss_state = LossState} = State) ->
    State1 = flush_event(send_probe_packet(app, State), event),
    Grace = max(quic_loss:base_pto(LossState), ?DISCONNECT_GRACE_MS),
    Ref = erlang:start_timer(Grace, self(), disconnect_final),
    {keep_state, State1#state{disconnect_timer = {final, Ref}}}.

%% The disconnect timeout elapsed with ack-eliciting data in flight and
%% no ACK: declare the peer dead instead of probing until the idle
%% timeout. This is how a client escapes a restarted peer whose stateless
%% resets it cannot recognise.
declare_peer_dead(State) ->
    ?LOG_NOTICE(
        #{
            what => disconnect_timeout,
            in_flight => quic_loss:bytes_in_flight(State#state.loss_state),
            pto_count => quic_loss:pto_count(State#state.loss_state)
        },
        ?QUIC_LOG_META
    ),
    initiate_close(disconnect_timeout, cancel_disconnect_timer(State)).

cancel_disconnect_timer(#state{disconnect_timer = undefined} = State) ->
    State;
cancel_disconnect_timer(#state{disconnect_timer = {final, _}} = State) ->
    State#state{disconnect_timer = undefined};
cancel_disconnect_timer(#state{disconnect_timer = Ref} = State) ->
    cancel_timer(Ref),
    State#state{disconnect_timer = undefined}.

%% A confirmed connection with nothing in flight has no deadline to
%% check: the first PTO or loss timeout of a later flight arms the check
%% again. Before confirmation no PTO runs for Application Data, so the
%% check keeps itself armed.
rearm_disconnect_timer(#state{loss_state = LossState} = State) ->
    case
        quic_loss:handshake_confirmed(LossState) andalso
            quic_loss:bytes_in_flight(LossState) =:= 0
    of
        true -> State;
        false -> arm_disconnect_timer(State)
    end.

ensure_disconnect_timer(#state{disconnect_timer = undefined} = State) ->
    arm_disconnect_timer(State);
ensure_disconnect_timer(State) ->
    State.

%% Arm the disconnect check at the deadline itself. Lazy, like the idle
%% timer: a fire that finds the deadline moved re-arms the remainder.
%% The delay is never zero, so this cannot spin the way a re-arm derived
%% from a stale timestamp would.
arm_disconnect_timer(#state{cfg = #conn_cfg{disconnect_timeout = infinity}} = State) ->
    cancel_disconnect_timer(State);
arm_disconnect_timer(
    #state{loss_state = LossState, cfg = #conn_cfg{disconnect_timeout = DT}} = State
) ->
    Delay =
        case quic_loss:last_progress(LossState) of
            undefined ->
                DT;
            T ->
                case quic_loss:bytes_in_flight(LossState) > 0 of
                    true -> max(1, (T + DT) - erlang:monotonic_time(millisecond));
                    false -> DT
                end
        end,
    State1 = cancel_disconnect_timer(State),
    Ref = erlang:start_timer(Delay, self(), disconnect_check),
    State1#state{disconnect_timer = Ref}.

%% Disconnect-timeout option: how long ack-eliciting data may stay in
%% flight without any ACK before the peer is declared dead.
disconnect_timeout_opt(Opts) ->
    case maps:get(disconnect_timeout, Opts, 16000) of
        infinity -> infinity;
        T when is_integer(T), T >= 1000 -> T;
        _ -> 16000
    end.

calculate_keep_alive_interval(Opts) ->
    case maps:get(keep_alive_interval, Opts, disabled) of
        disabled -> disabled;
        0 -> disabled;
        auto -> auto;
        Interval when is_integer(Interval), Interval >= 5000 -> Interval;
        Interval when is_integer(Interval) -> 5000
    end.

%% `auto' is half the idle timeout in force, which is the smaller of the
%% two advertised (RFC 9000 Section 10.1) and so known only once the
%% peer's transport parameters are.
resolve_keep_alive_interval(
    #state{
        transport_params = TP,
        cfg = #conn_cfg{keep_alive_interval = auto, idle_timeout = Local} = Cfg
    } = State
) ->
    Interval =
        case advertised_idle_timeout(Local, maps:get(max_idle_timeout, TP, 0)) of
            0 -> disabled;
            IdleTimeout -> max(1000, IdleTimeout div 2)
        end,
    State#state{cfg = Cfg#conn_cfg{keep_alive_interval = Interval}};
resolve_keep_alive_interval(State) ->
    State.

%% Set keep-alive timer
%% Uses unique reference in message to detect stale timer events
set_keep_alive_timer(#state{cfg = #conn_cfg{keep_alive_interval = disabled}} = State) ->
    State#state{keep_alive_timer = undefined};
set_keep_alive_timer(
    #state{
        last_activity = LastActivity,
        cfg = #conn_cfg{
            keep_alive_interval = Interval
        }
    } = State
) ->
    %% Lazy re-arm against last_activity (same model as the idle timer):
    %% full interval on the initial arm, the remainder on a spurious fire.
    Now = erlang:monotonic_time(millisecond),
    arm_keep_alive_timer(State, max(0, (LastActivity + Interval) - Now)).

%% Time to the next PING after one was sent. With both ends on the same
%% interval the client goes first, so each interval carries one PING, not
%% one from each end (RFC 9000 Section 10.1.2).
keep_alive_period(#state{cfg = #conn_cfg{role = client, keep_alive_interval = Interval}}) ->
    Interval - Interval div 16;
keep_alive_period(#state{cfg = #conn_cfg{keep_alive_interval = Interval}}) ->
    Interval.

%% Arm the keep-alive timer with an explicit delay.
arm_keep_alive_timer(#state{cfg = #conn_cfg{keep_alive_interval = disabled}} = State, _Delay) ->
    State#state{keep_alive_timer = undefined};
arm_keep_alive_timer(#state{keep_alive_timer = OldTimer} = State, Delay) ->
    cancel_timer(OldTimer),
    Ref = erlang:start_timer(Delay, self(), keep_alive_timeout),
    State#state{keep_alive_timer = Ref}.

%%====================================================================
%% Pacing Timer Management (RFC 9002 §7.7)
%%====================================================================

%% Set pacing timer if not already set
%% Only sets a timer if there's data queued and no existing timer
%% Uses unique reference in message to detect stale timer events
maybe_set_pacing_timer(0, State) ->
    %% No delay - don't set timer
    State;
maybe_set_pacing_timer(_Delay, #state{pacing_timer = Ref} = State) when Ref =/= undefined ->
    %% Timer already set - leave it
    State;
maybe_set_pacing_timer(Delay, #state{pacing_timer = undefined} = State) ->
    %% Set new pacing timer
    ?LOG_DEBUG(#{what => pacing_timer_set, delay_ms => Delay}, ?QUIC_LOG_META),
    Ref = erlang:start_timer(Delay, self(), pacing_timeout),
    State#state{pacing_timer = Ref}.

%% Burst budget: bounds packets emitted per drain (see burst_budget).
burst_exhausted(#state{burst_sent = Sent, cfg = #conn_cfg{burst_budget = Budget}}) ->
    Sent >= Budget.

%% Arm a zero-delay pacing continuation so the queued remainder is
%% drained in the next event-loop pass, after any pending ACK / loss
%% feedback in the mailbox. Reuses the pacing message so the drain and
%% stale-reference handling are shared with real pacing, but sends it
%% directly: send_after(0) goes through the timer wheel, whose ~1 ms
%% service tick would clock every burst continuation (64 packets/ms
%% caps bulk streams at ~85 MB/s regardless of rate).
arm_burst_continuation(#state{pacing_timer = Ref} = State) when Ref =/= undefined ->
    State;
arm_burst_continuation(State) ->
    Ref = make_ref(),
    self() ! {timeout, Ref, pacing_timeout},
    State#state{pacing_timer = Ref}.

%% Convert state to map for debugging
state_to_map(#state{} = S) ->
    #{
        scid => (S#state.cfg)#conn_cfg.scid,
        dcid => S#state.dcid,
        role => (S#state.cfg)#conn_cfg.role,
        version => S#state.version,
        tls_state => (S#state.hs)#hs.tls_state,
        alpn => S#state.alpn,
        streams => maps:size(S#state.streams),
        data_sent => S#state.data_sent,
        data_received => S#state.data_received,
        send_queue_bytes => S#state.send_queue_bytes,
        send_queue_count => S#state.send_queue_count,
        %% Per-connection send-path observability. send_backend is
        %% `direct' when the connection bypasses quic_socket (typical
        %% server connections before the batching opt-in landed).
        send_backend => send_backend(S#state.socket_state),
        send_batching_enabled => send_batching_enabled(S#state.socket_state),
        send_gso_supported => send_gso_supported(S#state.socket_state),
        recv_buffer_bytes => S#state.recv_buffer_bytes,
        max_data_local => S#state.max_data_local,
        fc_last_stream_update => S#state.fc_last_stream_update,
        fc_last_conn_update => S#state.fc_last_conn_update,
        fc_max_receive_window => (S#state.cfg)#conn_cfg.fc_max_receive_window,
        idle_timer_armed => S#state.idle_timer =/= undefined,
        keep_alive_timer_armed => S#state.keep_alive_timer =/= undefined,
        %% CID rotation observability: local_cid_count includes sequence 0,
        %% peer_cid_count is what the peer has issued to us.
        local_cid_count => quic_cid:local_active_count(S#state.cid_pool_state),
        peer_cid_count => quic_cid:peer_active_count(S#state.cid_pool_state)
    }.

%% Send-path observability helpers. Each reads one field from the
%% current #socket_state{} via quic_socket:info/1 (single map lookup),
%% or returns the "no batching wrapper" value when socket_state is
%% undefined.
send_backend(undefined) ->
    direct;
send_backend(SocketState) ->
    maps:get(backend, quic_socket:info(SocketState)).

send_batching_enabled(undefined) ->
    false;
send_batching_enabled(SocketState) ->
    maps:get(batching_enabled, quic_socket:info(SocketState)).

send_gso_supported(undefined) ->
    false;
send_gso_supported(SocketState) ->
    maps:get(gso_supported, quic_socket:info(SocketState)).

send_batch_counters(undefined) ->
    {0, 0, 0, 0};
send_batch_counters(SocketState) ->
    Info = quic_socket:info(SocketState),
    {
        maps:get(batch_flushes, Info),
        maps:get(packets_coalesced, Info),
        maps:get(gso_flushes, Info),
        maps:get(batch_pending, Info)
    }.

%% Normalize ALPN list - handles binary, list of binaries, list of strings
normalize_alpn_list(undefined) ->
    [];
normalize_alpn_list(V) when is_binary(V) ->
    [V];
normalize_alpn_list([]) ->
    [];
normalize_alpn_list([H | _] = L) when is_binary(H) ->
    L;
normalize_alpn_list([H | _] = L) when is_list(H) ->
    [list_to_binary(S) || S <- L];
normalize_alpn_list([H | _] = L) when is_atom(H) ->
    [atom_to_binary(A, utf8) || A <- L];
normalize_alpn_list(_) ->
    [].

%%====================================================================
%% Key Update (RFC 9001 Section 6)
%%====================================================================

%% @doc Initiate a key update.
%% Derives new application secrets and keys, switches to the new key phase.
%% RFC 9001 Section 6.6: HP keys are NOT rotated during key updates.
%% Count an outgoing 1-RTT packet toward the AEAD confidentiality limit
%% and force a key update before it is reached (RFC 9001 §6.6). Only the
%% first over-limit packet in an idle phase triggers the update; the
%% counter resets when the new phase begins. The limit is a MUST, so
%% this update does not wait out the three PTOs of Section 6.5.
%% N packets at once, for the chunk-run sender.
maybe_force_key_update(#state{key_state = undefined} = State, _N) ->
    State;
maybe_force_key_update(#state{key_state = KeyState} = State, N) ->
    {NewKeyState, KeyAction} = count_sealed(KeyState, N),
    after_sealed(KeyAction, State#state{key_state = NewKeyState}).

%% The key state with N more packets sealed, and what the confidentiality
%% limit asks for: a key update, or a close when the last update is not
%% confirmed, so that another is not possible.
count_sealed(undefined, _N) ->
    {undefined, none};
count_sealed(#key_update_state{send_count = Count, update_state = Update} = KeyState, N) ->
    NewCount = Count + N,
    Action =
        case Update of
            idle when NewCount >= ?KEY_UPDATE_AT -> update;
            idle -> none;
            _ when Count < ?KEY_CLOSE_AT, NewCount >= ?KEY_CLOSE_AT -> close;
            _ -> none
        end,
    {KeyState#key_update_state{send_count = NewCount}, Action}.

after_sealed(none, State) ->
    State;
after_sealed(update, #state{loss_state = LossState, key_state = KeyState} = State) ->
    case LossState =:= undefined orelse quic_loss:handshake_confirmed(LossState) of
        true ->
            initiate_key_update(State);
        false when KeyState#key_update_state.send_count >= ?KEY_CLOSE_AT ->
            after_sealed(close, State);
        false ->
            %% No update before that (RFC 9001 Section 6.1).
            State
    end;
after_sealed(close, State) ->
    %% The send path cannot change state: `connected' closes.
    gen_statem:cast(self(), aead_limit),
    State.

%% ChaCha20-Poly1305 has no limit that can be reached.
key_update_overdue(#state{
    loss_state = LossState,
    key_state = #key_update_state{
        send_count = Count, update_state = Update, current_keys = {#crypto_keys{cipher = Cipher}, _}
    }
}) ->
    Count >= ?KEY_CLOSE_AT andalso Cipher =/= chacha20_poly1305 andalso
        (Update =/= idle orelse not quic_loss:handshake_confirmed(LossState));
key_update_overdue(_State) ->
    false.

initiate_key_update(#state{key_state = KeyState} = State) ->
    #key_update_state{
        current_phase = CurrentPhase,
        current_keys = CurrentKeys,
        client_app_secret = ClientSecret,
        server_app_secret = ServerSecret
    } = KeyState,

    %% Get cipher and HP keys from current keys (HP keys don't change)
    {OldClientKeys, OldServerKeys} = CurrentKeys,
    Cipher = OldClientKeys#crypto_keys.cipher,

    %% Derive new secrets using "quic ku" label
    {NewClientSecret, {NewClientKey, NewClientIV, _}} =
        quic_keys:derive_updated_keys(ClientSecret, Cipher, State#state.version),
    {NewServerSecret, {NewServerKey, NewServerIV, _}} =
        quic_keys:derive_updated_keys(ServerSecret, Cipher, State#state.version),

    %% Create new crypto_keys records (preserve HP keys per RFC 9001 Section 6.6)
    NewClientKeys = #crypto_keys{
        key = NewClientKey,
        iv = NewClientIV,
        % HP key unchanged
        hp = OldClientKeys#crypto_keys.hp,
        cipher = Cipher,
        key_id = quic_aead_ctx:key_id(NewClientKey),
        hp_id = OldClientKeys#crypto_keys.hp_id
    },
    NewServerKeys = #crypto_keys{
        key = NewServerKey,
        iv = NewServerIV,
        % HP key unchanged
        hp = OldServerKeys#crypto_keys.hp,
        cipher = Cipher,
        key_id = quic_aead_ctx:key_id(NewServerKey),
        hp_id = OldServerKeys#crypto_keys.hp_id
    },

    %% Toggle key phase
    NewPhase = 1 - CurrentPhase,

    %% Update key state. Locally initiated: this transition is not
    %% driven by unauthenticated input (the key_update API call or the
    %% AEAD confidentiality limit), so the replaced generation's
    %% contexts drop and any pending retirement of it is cancelled
    %% immediately rather than through a deferred commit.
    NewKeyState = candidate_replace_prev_keys(
        CurrentKeys,
        KeyState#key_update_state{
            current_phase = NewPhase,
            current_keys = {NewClientKeys, NewServerKeys},
            client_app_secret = NewClientSecret,
            server_app_secret = NewServerSecret,
            update_state = initiated,
            % New phase: reset the AEAD send counter.
            send_count = 0,
            recv_first_pn = undefined
        }
    ),

    State1 = State#state{
        app_keys = {NewClientKeys, NewServerKeys},
        key_state = element(1, NewKeyState)
    },
    commit_key_selection(element(2, NewKeyState), State1).

%% @doc Handle receiving a packet with a different key phase.
%% This is called when we receive a packet with a key phase that differs
%% from our current phase, indicating the peer has initiated a key update.
handle_peer_key_update(#state{key_state = KeyState} = State) ->
    #key_update_state{
        current_phase = CurrentPhase,
        current_keys = CurrentKeys,
        client_app_secret = ClientSecret,
        server_app_secret = ServerSecret,
        update_state = UpdateState
    } = KeyState,

    case UpdateState of
        initiated ->
            %% We initiated, peer responded - complete the update.
            %% The transitioning generation leaves with the candidate;
            %% its contexts drop only once the packet that completed
            %% the update has authenticated (commit_key_selection/2).
            {NewKeyState, Retire} = candidate_replace_prev_keys(undefined, KeyState),
            {State#state{key_state = NewKeyState}, Retire};
        idle ->
            %% Peer initiated - we need to respond by deriving new keys
            %% RFC 9001 Section 5.4: HP keys are NOT rotated during key updates
            {OldClientKeys, OldServerKeys} = CurrentKeys,
            Cipher = OldClientKeys#crypto_keys.cipher,

            %% Derive new secrets
            {NewClientSecret, {NewClientKey, NewClientIV, _}} =
                quic_keys:derive_updated_keys(ClientSecret, Cipher, State#state.version),
            {NewServerSecret, {NewServerKey, NewServerIV, _}} =
                quic_keys:derive_updated_keys(ServerSecret, Cipher, State#state.version),

            NewClientKeys = #crypto_keys{
                key = NewClientKey,
                iv = NewClientIV,
                % HP key unchanged
                hp = OldClientKeys#crypto_keys.hp,
                cipher = Cipher,
                key_id = quic_aead_ctx:key_id(NewClientKey),
                hp_id = OldClientKeys#crypto_keys.hp_id
            },
            NewServerKeys = #crypto_keys{
                key = NewServerKey,
                iv = NewServerIV,
                % HP key unchanged
                hp = OldServerKeys#crypto_keys.hp,
                cipher = Cipher,
                key_id = quic_aead_ctx:key_id(NewServerKey),
                hp_id = OldServerKeys#crypto_keys.hp_id
            },

            NewPhase = 1 - CurrentPhase,
            {NewKeyState, Retire} = candidate_replace_prev_keys(
                CurrentKeys,
                KeyState#key_update_state{
                    current_phase = NewPhase,
                    current_keys = {NewClientKeys, NewServerKeys},
                    client_app_secret = NewClientSecret,
                    server_app_secret = NewServerSecret,
                    update_state = responding,
                    send_count = 0,
                    recv_first_pn = undefined
                }
            ),
            {
                State#state{
                    app_keys = {NewClientKeys, NewServerKeys},
                    key_state = NewKeyState
                },
                Retire
            };
        responding ->
            %% Already responding, just continue
            {State, none}
    end.

%% @doc Select the appropriate keys for decryption based on the received key phase.
%% Returns {Keys, CandidateState, Retire} where CandidateState carries a
%% key-update transition that has NOT happened yet, and Retire names what
%% it would replace: none, or {retire_prev, OldPrev}. The candidate and
%% its cleanup commit only after the packet authenticates
%% (commit_key_selection/2, called from the decode success branch) — a
%% forged packet reaches key selection but never its side effects.
select_decrypt_keys(_ReceivedKeyPhase, _PN, #state{key_state = undefined} = State) ->
    %% No key state yet, use app_keys directly (should not happen in practice)
    {State#state.app_keys, State, none};
select_decrypt_keys(ReceivedKeyPhase, PN, #state{key_state = KeyState} = State) ->
    #key_update_state{
        current_phase = CurrentPhase,
        current_keys = CurrentKeys,
        prev_keys = PrevKeys,
        update_state = UpdateState
    } = KeyState,

    case ReceivedKeyPhase of
        CurrentPhase when UpdateState =:= idle ->
            %% Same phase, no update in progress.
            {CurrentKeys, State, none};
        CurrentPhase ->
            %% A packet in the current phase confirms the in-progress key
            %% update: return to idle so the next update (ours or, after a
            %% peer update, the peer's) can proceed (RFC 9001 §6.1). We keep
            %% prev_keys for the transition so a delayed old-phase packet
            %% still decrypts, while never re-deriving keys for an old phase
            %% (that path requires prev_keys = undefined), which avoids a
            %% replayed old-phase packet flipping keys backward.
            {CurrentKeys,
                State#state{
                    key_state = KeyState#key_update_state{update_state = idle}
                },
                none};
        _ ->
            %% RFC 9001 §6.5: once the current phase is confirmed, a packet
            %% in the other phase numbered above everything received so far
            %% starts the peer's next update; one below it is a late packet
            %% from the previous phase.
            NewerThanAll =
                case get_largest_recv(app, State) of
                    undefined -> true;
                    Largest -> PN > Largest
                end,
            PeerUpdate = PrevKeys =:= undefined orelse (UpdateState =:= idle andalso NewerThanAll),
            case PeerUpdate of
                true ->
                    {State1, Retire} = handle_peer_key_update(State),
                    {State1#state.key_state#key_update_state.current_keys, State1, Retire};
                false ->
                    {PrevKeys, State, none}
            end
    end.

%% A key-update transition as a pure record transformation: NewKeyState
%% carries NewPrev, and the action names the generation it replaces, for
%% the commit step to clean up after authentication. No side effects.
candidate_replace_prev_keys(NewPrev, KeyState) ->
    OldPrev = KeyState#key_update_state.prev_keys,
    Retire =
        case OldPrev of
            undefined -> none;
            _ -> {retire_prev, OldPrev}
        end,
    {KeyState#key_update_state{prev_keys = NewPrev}, Retire}.

%% Commit a key selection after the packet authenticated: apply the
%% deferred cleanup the transition named. The candidate's record state
%% is already in place; nothing is reinstalled or rediscovered here.
%% The second argument is the candidate state, returned unchanged so
%% the decode path can keep going through it; replace_prev_keys/2
%% passes ok and discards the result.
%%
%% The pending retirement timer of the replaced generation goes with
%% it: its deadline described keys that are leaving, and firing it
%% after a replacement would retire the new generation's previous
%% keys too early. The fresh deadline is armed by the first
%% authenticated packet under the new current keys (opened_with/3).
commit_key_selection(none, State) ->
    State;
commit_key_selection({retire_prev, OldPrev}, State) ->
    %% Only the replaced value's AEAD contexts go; the HP context is
    %% shared with the live keys (RFC 9001 Sections 5.4 and 6.1) and
    %% stays.
    quic_aead_ctx:discard_aead(OldPrev),
    cancel_prev_keys_retirement(State).

%% Trusted local transitions: the same two stages the decode path
%% uses, run back to back. initiate_key_update/1 is the only caller;
%% nothing here is reachable from unauthenticated input.

%% Cancel a pending old-read-key retirement and clear its fields. The
%% deadline described keys that are being replaced; the next deadline
%% is armed by the first authenticated packet under the new current
%% keys (RFC 9001 Section 6.5).
cancel_prev_keys_retirement(#state{prev_keys_retire_timer = undefined} = State) ->
    State;
cancel_prev_keys_retirement(
    #state{
        prev_keys_retire_timer = Timer, prev_keys_retire_deadline = _Deadline
    } = State
) ->
    _ = cancel_timer(Timer),
    State#state{prev_keys_retire_timer = undefined, prev_keys_retire_deadline = undefined}.

%% RFC 9001 Section 6.5: after three PTOs the old read keys and their
%% corresponding secrets are discarded. What that is here: the
%% #crypto_keys{} pair in prev_keys - key, IV and the HP key record,
%% whose contexts the retirement drops while the HP key value itself
%% lives on in the current keys - and nothing else. The application
%% traffic secrets are the current generation's (they derive the next
%% update) and stay; recv_first_pn describes the current generation
%% and stays until the next update resets it.
retire_prev_keys(#state{key_state = #key_update_state{prev_keys = undefined}} = State) ->
    cancel_prev_keys_retirement(State);
retire_prev_keys(
    #state{
        key_state = #key_update_state{prev_keys = OldPrev} = KS
    } = State
) ->
    quic_aead_ctx:discard_aead(OldPrev),
    State#state{
        key_state = KS#key_update_state{prev_keys = undefined},
        prev_keys_retire_timer = undefined,
        prev_keys_retire_deadline = undefined
    }.

%% @doc Get the current key phase for sending.
get_current_key_phase(#state{key_state = undefined}) -> 0;
get_current_key_phase(#state{key_state = KeyState}) -> KeyState#key_update_state.current_phase.

%%====================================================================
%% Connection Migration (RFC 9000 Section 9)
%%====================================================================

%% @doc Initiate path validation by sending PATH_CHALLENGE to the new path.
%% RFC 9000 Section 8.2: PATH_CHALLENGE must be sent to the path being validated.
%% Returns updated state with the path in validating status.
-spec initiate_path_validation({inet:ip_address(), inet:port_number()}, #state{}) -> #state{}.
initiate_path_validation(RemoteAddr, State) ->
    case start_path_probe(RemoteAddr, State) of
        {ok, #state{server_addrs = Known} = State1, _DCID, _Seq} ->
            %% From now on the server's packets from there are read (Section 9.6).
            State1#state{server_addrs = Known#{RemoteAddr => []}};
        none ->
            State
    end.

%% Bind a CID to the path, record it, and send the first PATH_CHALLENGE
%% under it. The CID is bound before the path's first packet, so the probe
%% itself is already unlinkable from the old path (RFC 9000 Section 9.5),
%% and `none' means the path cannot be probed at all.
-spec start_path_probe({inet:ip_address(), inet:port_number()}, #state{}) ->
    {ok, #state{}, binary(), non_neg_integer()} | none.
start_path_probe(RemoteAddr, State) ->
    case bind_path_cid(RemoteAddr, State) of
        {ok, State0, DCID, Seq} ->
            ChallengeData = crypto:strong_rand_bytes(8),
            PathState = arm_path_probe_timer(
                #path_state{
                    remote_addr = RemoteAddr,
                    status = validating,
                    challenge_data = ChallengeData,
                    challenge_count = 1,
                    bytes_sent = 0,
                    bytes_received = 0,
                    dcid = DCID,
                    dcid_seq = Seq
                },
                State0
            ),
            State1 = State0#state{
                mig = (State0#state.mig)#mig{
                    alt_paths = [PathState | (State0#state.mig)#mig.alt_paths]
                }
            },
            {ok, send_path_challenge(RemoteAddr, ChallengeData, DCID, State1), DCID, Seq};
        none ->
            none
    end.

%% RFC 9000 Section 8.2.1: a PATH_CHALLENGE that goes unanswered is sent
%% again. The challenge data identifies the attempt, so a timer for one
%% that was answered or replaced finds nothing.
arm_path_probe_timer(#path_state{remote_addr = Addr, challenge_data = Data} = Path0, State) ->
    Path = cancel_probe_timer(Path0),
    Ref = erlang:send_after(
        path_validation_timeout(State), self(), {path_probe_timeout, Addr, Data}
    ),
    Path#path_state{probe_timer = Ref}.

%% A path leaving validation takes no resend timer with it.
cancel_probe_timer(#path_state{probe_timer = Ref} = Path) ->
    cancel_timer(Ref),
    Path#path_state{probe_timer = undefined}.

path_validation_timeout(#state{loss_state = undefined}) ->
    3000;
path_validation_timeout(#state{loss_state = LossState}) ->
    3 * quic_loss:base_pto(LossState).

handle_path_probe_timeout(Addr, Data, #state{mig = #mig{alt_paths = Paths}} = State) ->
    case lists:keytake(Addr, #path_state.remote_addr, Paths) of
        {value, #path_state{status = validating, challenge_data = Data} = Path, Others} ->
            retry_path_probe(Path, Others, State);
        _ ->
            State
    end.

%% A path the connection already sends on (after quic:migrate/1) is never
%% abandoned: its CID is the one in use, and giving up would leave nothing
%% to send on. It is probed until it answers or the connection times out.
retry_path_probe(#path_state{challenge_count = Count, dcid = DCID} = Path0, Others, State0) when
    Count < 3; DCID =:= State0#state.dcid
->
    Path = arm_path_probe_timer(
        Path0#path_state{
            challenge_data = crypto:strong_rand_bytes(8), challenge_count = Count + 1
        },
        State0
    ),
    State = State0#state{mig = (State0#state.mig)#mig{alt_paths = [Path | Others]}},
    send_path_challenge_to_addr(
        Path#path_state.remote_addr, Path#path_state.challenge_data, Path#path_state.dcid, State
    );
retry_path_probe(Path, Others, State) ->
    retire_abandoned_path_cid(
        cancel_probe_timer(Path), State#state{mig = (State#state.mig)#mig{alt_paths = Others}}
    ).

%% Take a peer CID for a path, keyed by its address so the same path never
%% binds twice.
bind_path_cid(PathRef, #state{cid_pool_state = Pool, dcid = CurrentDCID} = State) ->
    case quic_cid:bind_peer_cid(Pool, PathRef, CurrentDCID) of
        {ok, Pool1, DCID, Seq} -> {ok, State#state{cid_pool_state = Pool1}, DCID, Seq};
        none -> none
    end.

%% The path to an address of the server a client does not send to, with a CID of
%% its own: a response must not carry the CID of another path (RFC 9000 Section
%% 9.5).
other_server_path(Addr, Via, State) ->
    {Known, Others} = lists:partition(fun(P) -> is_path(Addr, Via, P) end, alt_paths(State)),
    Path0 = hd(Known ++ [#path_state{remote_addr = Addr, via = Via}]),
    case with_usable_cid(Path0, State) of
        {Path, State1} -> {Path, keep_probed_path(Path, Others, State1)};
        none -> none
    end.

%% Retire the CID of an abandoned path unless another path has it, as when the
%% network moved the peer and it kept its CID.
retire_abandoned_path_cid(#path_state{dcid = DCID}, State) when
    DCID =/= undefined, DCID =/= <<>>
->
    case lists:member(DCID, path_cids(State)) of
        true -> State;
        false -> retire_path_cid(DCID, State)
    end;
retire_abandoned_path_cid(_PathState, State) ->
    State.

%% Retire the CID we moved away from, unless the path kept using it (a NAT
%% rebinding, where no switch happened).
retire_replaced_dcid(Same, Same, State) -> State;
retire_replaced_dcid(OldDCID, _NewDCID, State) -> retire_path_cid(OldDCID, State).

%% Retire a CID a path has stopped using and announce it; the entry goes
%% once the peer acknowledges that. RFC 9000 Section 5.1.2: a CID we will
%% not use again is retired rather than left outstanding against the
%% peer's limit.
retire_path_cid(undefined, State) ->
    State;
retire_path_cid(CID, #state{cid_pool_state = Pool} = State) ->
    case quic_cid:retire_peer(Pool, CID) of
        {ok, Pool1, SeqNum} ->
            send_retire_connection_ids([SeqNum], State#state{cid_pool_state = Pool1});
        {error, retire_limit_exceeded} ->
            retire_limit_close(State);
        not_found ->
            State
    end.

%% The CIDs of the path in use, of the one being validated, of the one to go
%% back to and of the probed ones. Paths share one when the peer gave no
%% other.
path_cids(#state{dcid = Current, mig = Mig}) ->
    #mig{pending_peer_validation = Pending, validated_dcid = Back, alt_paths = Probed} = Mig,
    [Current, Back | [DCID || #path_state{dcid = DCID} <- [Pending | Probed]]].

%% @doc Send PATH_CHALLENGE frame to a specific address.
%% This is used for path validation where the probe must go to the new path.
%% Uses the same packet encoding as send_frame but sends to a different address.
%% A probe carries the CID bound to the path it probes: RFC 9000 Section 9.5
%% forbids reusing a CID across paths, and the challenge is the path's first
%% packet.
send_path_challenge(Addr, ChallengeData, DCID, State) ->
    send_path_challenge(Addr, ChallengeData, DCID, current_via(State), State).

send_path_challenge(
    {IP, Port},
    ChallengeData,
    DCID,
    Via,
    #state{
        app_keys = AppKeys,
        pn_app = PNSpace,
        cfg = #conn_cfg{
            role = Role
        }
    } = State
) ->
    %% Check we have app keys for encryption
    case AppKeys of
        {ClientKeys, ServerKeys} when ClientKeys =/= undefined, ServerKeys =/= undefined ->
            %% Select correct keys based on role
            EncryptKeys =
                case Role of
                    client -> ClientKeys;
                    server -> ServerKeys
                end,

            %% Build PATH_CHALLENGE frame
            ChallengeFrame = {path_challenge, ChallengeData},
            Payload = quic_frame:encode(ChallengeFrame),

            %% Get packet number and key phase
            PN = PNSpace#pn_space.next_pn,
            PNLen = send_pn_length(app, PN, State),
            Room = room_to({IP, Port}, Via, State),
            PaddedPayload = pad_for_path_validation(Payload, DCID, PNLen, Room),
            KeyPhase = get_current_key_phase(State),

            %% Build first byte for short header
            FirstByte = short_header_first_byte(KeyPhase, PNLen, State),

            %% Encrypt packet
            #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = EncryptKeys,
            Packet = quic_aead:protect_short_packet(
                Cipher, Key, IV, HP, PN, FirstByte, DCID, PaddedPayload
            ),

            %% Send to the specific path address (not current remote_addr)
            PacketSize = byte_size(Packet),
            case
                quic_cid:usable(State#state.cid_pool_state, DCID) andalso PacketSize =< Room andalso
                    send_packet_via(Via, IP, Port, Packet, State)
            of
                ok ->
                    %% Update path bytes_sent for anti-amplification tracking
                    State1 = charge_path({IP, Port}, Via, PacketSize, State),
                    State2 = note_short_challenge(ChallengeData, PacketSize, State1),
                    %% Increment packet number
                    NewPnApp = PNSpace#pn_space{next_pn = PN + 1},
                    maybe_force_key_update(State2#state{pn_app = NewPnApp}, 1);
                _ ->
                    State
            end;
        _ ->
            %% No app keys yet, can't send path validation
            ?LOG_DEBUG(#{what => path_challenge_no_keys}, ?QUIC_LOG_META),
            State
    end.

note_short_challenge(
    Data,
    Size,
    #state{
        mig =
            #mig{
                pending_peer_validation =
                    #path_state{challenge_data = Data, short_challenges = Short} =
                        Path
            } = Mig
    } = State
) when Size < 1200 ->
    State#state{
        mig = Mig#mig{
            pending_peer_validation = Path#path_state{
                short_challenges = add_short_challenge(Data, Short)
            }
        }
    };
note_short_challenge(_Data, _Size, State) ->
    State.

%% A path keeps its two latest short challenges, without repeats.
add_short_challenge(Data, Short) ->
    case lists:member(Data, Short) of
        true -> Short;
        false -> lists:sublist([Data | Short], 2)
    end.

%% @doc Send PATH_RESPONSE to a specific address with proper 1200-byte padding.
%% RFC 9000 Section 8.2.1: PATH_RESPONSE MUST be padded to at least 1200 bytes.
%% RFC 9000 Section 8.2.2: PATH_RESPONSE MUST be sent to the source address of
%% the packet containing the PATH_CHALLENGE.
-spec send_path_response_to_addr(
    {inet:ip_address(), inet:port_number()},
    [binary()],
    #state{}
) -> #state{}.
send_path_response_to_addr(Addr, Datas, #state{current_packet_via = Via} = State) ->
    Frames = [{path_response, Data} || Data <- Datas],
    case on_path(Addr, Via, State) of
        true ->
            send_path_response_in_flight(Addr, Via, Frames, State);
        false ->
            case other_server_path(Addr, Via, State) of
                {#path_state{dcid = DCID}, State1} ->
                    send_path_frames(Addr, Via, DCID, Frames, State1);
                none ->
                    State
            end
    end.

%% On the current path the answer is in flight like any other packet
%% (RFC 9002 Sections 2 and 7), and waits for the window.
send_path_response_in_flight(Addr, Via, Frames, State0) ->
    case admit_in_flight(1200 - ?PACKET_OVERHEAD, State0) of
        {ok, State1, CCState} ->
            State = State1#state{cc_state = CCState},
            send_path_frames(Addr, Via, State#state.dcid, Frames, true, State);
        {blocked, State1} ->
            hold_frames(Frames, State1)
    end.

on_current_path(Addr, #state{current_packet_via = Via} = State) ->
    on_path(Addr, Via, State).

%% A probe on a path we are not on, such as a client checking the
%% preferred address: answer it and challenge the path back in the same
%% packet, under a CID of the path's own (RFC 9000 Sections 8.2 and 9.5).
%% The path is kept so the client's response validates it.
%%
%% A path that is being validated already has its CID, its challenge and its
%% limit, so it is only answered. That one is not the path in use while the
%% peer moves to the preferred address (Section 9.6.2).
answer_probe_on_new_path(
    Addr,
    Datas,
    #state{
        current_packet_via = Via,
        mig = #mig{pending_peer_validation = #path_state{remote_addr = Addr, via = Via} = Pending}
    } = State
) ->
    Frames = [{path_response, Data} || Data <- Datas],
    send_path_frames(Addr, Via, Pending#path_state.dcid, Frames, State);
answer_probe_on_new_path(
    Addr, Datas, #state{current_packet_via = Via, mig = #mig{pass_dcid = PassDCID}} = State
) ->
    State0 = seen_at(Via, PassDCID, 0, State),
    Probed =
        case
            [
                P
             || #path_state{dcid = DCID0} = P <- alt_paths(State0),
                is_path(Addr, Via, P),
                has_usable_cid(DCID0, State0)
            ]
        of
            [#path_state{dcid = D, dcid_seq = Q} | _] ->
                {ok, D, Q, State0};
            [] ->
                path_cid_for(Addr, Via, same_ip_probed_on_via(Addr, Via, State0), State0)
        end,
    case Probed of
        {ok, DCID, Seq, State1} -> answer_probe_on_new_path(Addr, Via, Datas, State1, DCID, Seq);
        none -> evict_oldest_probed_path(State0)
    end.

%% A probe from another port at the same IP carrying the same CID of ours as
%% an earlier probe on the same local socket may continue using that path's
%% peer CID (RFC 9000 Section 9.5), rather than consuming a fresh CID per port.
same_ip_probed_on_via(
    {IP, _Port}, Via, #state{mig = #mig{alt_paths = Paths, pass_dcid = Pass}}
) when Pass =/= undefined ->
    lists:any(
        fun(#path_state{remote_addr = {A, _}, via = V, peer_dcid = U}) ->
            A =:= IP andalso V =:= Via andalso U =:= Pass
        end,
        Paths
    );
same_ip_probed_on_via(_Addr, _Via, _State) ->
    false.

%% When a new probe or migration needs a peer CID and none is spare, drop
%% the oldest non-failed probed path (never the path in use) and retire its
%% CID so the peer can replenish the pool instead of waiting forever.
evict_oldest_probed_path(#state{mig = #mig{alt_paths = Paths} = Mig} = State) ->
    case
        lists:partition(
            fun(#path_state{remote_addr = A, via = V, dcid = D, status = St}) ->
                St =/= failed andalso not on_path(A, V, State) andalso
                    D =/= undefined andalso D =/= <<>>
            end,
            Paths
        )
    of
        {[], _} ->
            State;
        {Probed, Keep} ->
            {Newer, [Oldest]} = lists:split(length(Probed) - 1, Probed),
            retire_abandoned_path_cid(
                cancel_probe_timer(Oldest),
                State#state{mig = Mig#mig{alt_paths = Newer ++ Keep}}
            )
    end.

answer_probe_on_new_path(Addr, Via, Datas, #state{mig = Mig} = State, DCID, Seq) ->
    {Path0, Others} =
        case lists:partition(fun(P) -> is_path(Addr, Via, P) end, alt_paths(State)) of
            {[P | _], Rest} ->
                {P, Rest};
            {[], Rest} ->
                {#path_state{remote_addr = Addr, bytes_received = Mig#mig.pass_rx}, Rest}
        end,
    Path1 = Path0#path_state{
        dcid = DCID, dcid_seq = Seq, via = Via, peer_dcid = Mig#mig.pass_dcid
    },
    Room = path_room(Addr, Via, with_alt_path(Path1, Others, State)),
    {Path, Challenge} = challenge_within(Room, Path1),
    Frames = [{path_response, Data} || Data <- Datas] ++ Challenge,
    State1 = keep_probed_path(Path, Others, State),
    send_path_frames(Addr, Via, Path#path_state.dcid, Frames, State1).

%% The challenge a probed path is sent with Room left of its limit: a full
%% one, a short one that only validates the address, or none.
challenge_within(Room, Path) when Room >= 1200 ->
    Data = crypto:strong_rand_bytes(8),
    {Path#path_state{status = validating, challenge_data = Data, challenge_count = 1}, [
        {path_challenge, Data}
    ]};
challenge_within(Room, #path_state{short_challenges = Short} = Path) when
    Room >= ?SHORT_PROBE_ANSWER_SIZE
->
    Data = crypto:strong_rand_bytes(8),
    {Path#path_state{short_challenges = add_short_challenge(Data, Short)}, [{path_challenge, Data}]};
challenge_within(_Room, Path) ->
    {Path, []}.

with_alt_path(Path, Others, #state{mig = Mig} = State) ->
    State#state{mig = Mig#mig{alt_paths = [Path | Others]}}.

%% The latest probed paths are kept; the least recently probed is dropped.
%% The entry of the address in use holds its limit
%% (keep_current_validation/2) and stays.
keep_probed_path(Path, Others, State) ->
    {InUse, Probed} = lists:partition(
        fun(#path_state{remote_addr = Addr, via = Via}) -> on_path(Addr, Via, State) end, Others
    ),
    {Kept, Dropped} = lists:split(min(length(Probed), ?MAX_PROBED_PATHS - 1), Probed),
    lists:foldl(
        fun(P, S) -> retire_abandoned_path_cid(cancel_probe_timer(P), S) end,
        with_alt_path(Path, Kept ++ InUse, State),
        Dropped
    ).

alt_paths(#state{mig = #mig{alt_paths = Paths}}) -> Paths.

is_path(Addr, Via, #path_state{remote_addr = Addr, via = Via}) -> true;
is_path(_Addr, _Via, _Path) -> false.

%% One 1-RTT packet of path frames to Addr through the socket of path
%% Via, padded to 1200 bytes (RFC 9000 Section 8.2.1).
send_path_frames(Addr, Via, DCID, Frames, State) ->
    send_path_frames(Addr, Via, DCID, Frames, false, State).

send_path_frames(
    {IP, Port},
    Via,
    DCID,
    Frames,
    InFlight,
    #state{
        app_keys = AppKeys,
        pn_app = PNSpace,
        cfg = #conn_cfg{
            role = Role
        }
    } = State
) ->
    case AppKeys of
        {ClientKeys, ServerKeys} when ClientKeys =/= undefined, ServerKeys =/= undefined ->
            EncryptKeys =
                case Role of
                    client -> ClientKeys;
                    server -> ServerKeys
                end,
            Payload = iolist_to_binary([quic_frame:encode(F) || F <- Frames]),
            PN = PNSpace#pn_space.next_pn,
            PNLen = send_pn_length(app, PN, State),
            Room = room_to({IP, Port}, Via, State),
            PaddedPayload = pad_for_path_validation(Payload, DCID, PNLen, Room),
            KeyPhase = get_current_key_phase(State),
            FirstByte = short_header_first_byte(KeyPhase, PNLen, State),
            #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = EncryptKeys,
            Packet = quic_aead:protect_short_packet(
                Cipher, Key, IV, HP, PN, FirstByte, DCID, PaddedPayload
            ),
            PacketSize = byte_size(Packet),
            case
                quic_cid:usable(State#state.cid_pool_state, DCID) andalso PacketSize =< Room andalso
                    send_packet_via(Via, IP, Port, Packet, State)
            of
                ok ->
                    State1 = charge_path({IP, Port}, Via, PacketSize, State#state{
                        pn_app = PNSpace#pn_space{next_pn = PN + 1}
                    }),
                    Meta = {app, PN, PacketSize, Frames, true, InFlight},
                    maybe_force_key_update(
                        register_now(Meta, erlang:monotonic_time(millisecond), State1), 1
                    );
                %% Over the unvalidated-address limit: not sent, like a
                %% failed send; the peer's next probe is answered.
                false ->
                    State;
                {error, _Reason} ->
                    State
            end;
        _ ->
            ?LOG_DEBUG(#{what => path_response_no_keys}, ?QUIC_LOG_META),
            State
    end.

%% @doc Update bytes_sent for anti-amplification tracking on a path.
%% The peer can use one address on the listening socket and on that of the
%% preferred address: these are two paths.
-spec update_path_bytes_sent(
    {inet:ip_address(), inet:port_number()}, term(), non_neg_integer(), #state{}
) -> #state{}.
update_path_bytes_sent(Addr, Via, Bytes, #state{mig = #mig{alt_paths = AltPaths}} = State) ->
    NewAltPaths = [
        case is_path(Addr, Via, P) of
            true -> P#path_state{bytes_sent = P#path_state.bytes_sent + Bytes};
            false -> P
        end
     || P <- AltPaths
    ],
    State#state{mig = (State#state.mig)#mig{alt_paths = NewAltPaths}}.

%% @doc Initiate path validation for server's preferred address (RFC 9000 Section 9.6).
%% Client validates the preferred address before migrating to it.
%% Prefers IPv6 over IPv4 when both are available.
-spec record_preferred_address(#preferred_address{}, #state{}) -> #state{}.
record_preferred_address(#preferred_address{cid = CID, stateless_reset_token = Token} = PA, State0) ->
    State = State0#state{
        server_addrs = #{State0#state.remote_addr => []}
    },
    %% RFC 9000 Section 9.6: the client must use the CID the preferred
    %% address carries, which has an implicit sequence number of 1.
    case quic_cid:add_preferred_address_cid(State#state.cid_pool_state, CID, Token) of
        {ok, NewPool} ->
            State#state{
                cid_pool_state = NewPool, mig = (State#state.mig)#mig{preferred_address = PA}
            };
        {error, Reason} ->
            ?LOG_DEBUG(
                #{what => preferred_address_cid_rejected, reason => Reason},
                ?QUIC_LOG_META
            ),
            State#state{mig = (State#state.mig)#mig{preferred_address = PA}}
    end.

%% RFC 9000 Section 9.6.1: a client migrates to the preferred address
%% only once the handshake is confirmed. Either the confirmation or the
%% preferred address can come last, so both call this.
-spec maybe_probe_preferred_address(#state{}) -> #state{}.
maybe_probe_preferred_address(#state{mig = #mig{preferred_address = undefined}} = State) ->
    State;
maybe_probe_preferred_address(
    #state{loss_state = LossState, remote_addr = Current, mig = #mig{preferred_address = PA}} =
        State
) ->
    case
        LossState =/= undefined andalso quic_loss:handshake_confirmed(LossState) andalso
            select_preferred_addr(PA, Current)
    of
        false ->
            State;
        undefined ->
            State;
        RemoteAddr ->
            %% Once from each local port. With no CID for it, the probe waits
            %% for one (complete_waiting_path/1).
            case is_map_key(RemoteAddr, State#state.server_addrs) of
                true -> State;
                false -> initiate_path_validation(RemoteAddr, State)
            end
    end.

%% Select the preferred address in the family of the current path: the
%% client socket is bound to one family.
select_preferred_addr(
    #preferred_address{ipv6_addr = IPv6, ipv6_port = IPv6Port},
    {{_, _, _, _, _, _, _, _}, _}
) when IPv6 =/= undefined, IPv6Port =/= undefined ->
    {IPv6, IPv6Port};
select_preferred_addr(
    #preferred_address{ipv4_addr = IPv4, ipv4_port = IPv4Port},
    {{_, _, _, _}, _}
) when IPv4 =/= undefined, IPv4Port =/= undefined ->
    {IPv4, IPv4Port};
select_preferred_addr(_, _) ->
    undefined.

%% @doc Rebind socket to a new local port (simulates network change).
%% Open new before closing old so an allocation failure leaves the
%% caller's handle usable.
-spec rebind_socket(gen_udp:socket(), inet | inet6) -> {ok, gen_udp:socket()} | {error, term()}.
rebind_socket(OldSocket, Family) ->
    {ok, [{active, Active}]} = inet:getopts(OldSocket, [active]),
    case
        gen_udp:open(0, [binary, Family, {active, Active} | quic_socket:dont_fragment_opts(Family)])
    of
        {ok, NewSocket} ->
            gen_udp:close(OldSocket),
            {ok, NewSocket};
        {error, _} = Error ->
            Error
    end.

%% @doc Rebind the client's UDP socket for migration. Dispatches on
%% `#state.client_socket_backend' so both the gen_udp and opt-in
%% socket paths pick up a fresh local port without the other path's
%% primitives crashing on the wrong handle.
-spec rebind_client_socket(#state{}) -> {ok, #state{}} | {error, term()}.
rebind_client_socket(#state{cfg = #conn_cfg{client_socket_backend = socket}} = State) ->
    rebind_client_socket_otp(State);
rebind_client_socket(#state{cfg = #conn_cfg{client_socket_backend = adapter}}) ->
    %% Connection migration via fresh local UDP port has no analogue
    %% when the transport is a caller-supplied adapter.
    {error, not_supported_on_adapter};
rebind_client_socket(
    #state{socket = OldSocket, socket_state = OldSocketState, remote_addr = {RemoteIP, _}} = State
) ->
    %% Flush any pending batch to the old socket before rebinding so
    %% already-sequenced packets reach the server under the pre-migrate
    %% path. Without this flush, encrypted packets sitting in
    %% `#socket_state.batch_buffer' would either be silently dropped
    %% (old closed socket) or replayed from the new addr with stale
    %% CIDs (mis-routed on the server side).
    State0 = flush_socket_batch(State),
    case rebind_socket(OldSocket, address_family(RemoteIP)) of
        {ok, NewSocket} ->
            %% `#socket_state{}' kept its reference to the now-closed
            %% old socket. Swap the handle while preserving batching
            %% configuration; the clean batch buffer (from the flush
            %% above) starts fresh for post-migrate traffic.
            NewSocketState =
                case OldSocketState of
                    undefined ->
                        undefined;
                    _ ->
                        quic_socket:set_socket(State0#state.socket_state, NewSocket)
                end,
            {ok, State0#state{socket = NewSocket, socket_state = NewSocketState}};
        {error, _} = Error ->
            Error
    end.

%% Socket-NIF rebind. Open new first; tear down old only after new is up.
rebind_client_socket_otp(
    #state{
        remote_addr = {RemoteIP, _},
        socket_state = OldSocketState,
        client_receiver = OldReceiver
    } = State
) ->
    OpenOpts = #{backend => socket},
    case quic_socket:open_for_send(RemoteIP, OpenOpts) of
        {ok, NewSocketState} ->
            case
                quic_socket:start_client_receiver(
                    NewSocketState, self(), quic_socket:recv_queue_max(recv_queue_window(State))
                )
            of
                {ok, NewReceiver} ->
                    ok = quic_socket:stop_client_receiver(OldReceiver),
                    close_socket_state_quietly(OldSocketState),
                    NewSocket = quic_socket:get_socket(NewSocketState),
                    {ok, State#state{
                        socket = NewSocket,
                        socket_state = NewSocketState,
                        client_receiver = NewReceiver
                    }};
                {error, _} = Error ->
                    close_socket_state_quietly(NewSocketState),
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

close_socket_state_quietly(undefined) ->
    ok;
close_socket_state_quietly(SocketState) ->
    try quic_socket:close(SocketState) of
        _ -> ok
    catch
        _:_ -> ok
    end.

%%====================================================================
%% Server-Side Address Change Detection (RFC 9000 Section 9)
%%====================================================================

%% Before the handshake completes there is no path validation to fall
%% back on, and a NAT rebinding leaves the old address dead, so the
%% server sends to wherever the newest packet came from, within the
%% anti-amplification limit of that address.
follow_handshake_peer(RemoteAddr, Size, Before, #state{remote_addr = Current} = After) when
    RemoteAddr =/= Current
->
    case largest_received(After) =/= largest_received(Before) andalso kept_its_hs_cid(After) of
        true ->
            #hs{address_validated = Validated} = Before#state.hs,
            challenge_handshake_peer(
                RemoteAddr, Size, Validated, amp_followed(RemoteAddr, Size, After)
            );
        false ->
            After
    end;
follow_handshake_peer(_RemoteAddr, _Size, _Before, After) ->
    After.

%% The client has no spare CID to give before the handshake is complete, so it
%% is only followed when it kept its own (RFC 9000 Section 9.5). Going from the
%% one it made up to the one the server chose is not its own doing: Section 7.2
%% has it do so on the first packet it gets.
kept_its_hs_cid(#state{
    dcid = DCID,
    cfg = #conn_cfg{scid = SCID},
    cid_pool_state = Pool,
    mig = #mig{peer_dcid = Used, pass_dcid = Pass}
}) ->
    DCID =:= <<>> orelse Used =:= Pass orelse
        (Pass =:= SCID andalso
            not lists:keymember(Used, #cid_entry.cid, quic_cid:local_entries(Pool))).

%% The CID the client uses for its handshake, once it is known where it is.
note_hs_dcid(RemoteAddr, Before, #state{remote_addr = RemoteAddr, mig = Mig} = After) ->
    case largest_received(After) =/= largest_received(Before) of
        true -> note_peer_dcid(RemoteAddr, current_via(After), Mig#mig.pass_dcid, After);
        false -> After#state{mig = Mig#mig{pass_dcid = undefined}}
    end;
note_hs_dcid(_RemoteAddr, _Before, #state{mig = Mig} = After) ->
    After#state{mig = Mig#mig{pass_dcid = undefined}}.

with_pass_dcid(Datagram, #state{mig = Mig} = State) ->
    State#state{mig = Mig#mig{pass_dcid = datagram_dcid(Datagram, State)}}.

%% What the new address sent counts from here. The datagram that is open goes
%% there, and counts there, unless it is too large for what came from there:
%% then it goes to the old address. With no 1-RTT keys there is no path to hold
%% the limit of the new address (challenge_handshake_peer/4), so the
%% connection's own starts over.
amp_followed(NewAddr, Size, State0) ->
    State =
        case open_datagram_cost(State0) > 3 * Size of
            true -> flush_long_datagram(State0);
            false -> State0
        end,
    case State of
        #state{app_keys = undefined, hs = #hs{address_validated = false}} ->
            amp_add_received(Size, left_before_keys(NewAddr, Size, State));
        _ ->
            amp_add_received(Size, State)
    end.

%% The address the client leaves is challenged as well (RFC 9000 Section
%% 9.3.3), which takes 1-RTT keys. Until then its path and its limit are kept
%% (challenge_after_handshake/1). One it left before goes on with what it had,
%% where the datagram of Size bytes is counted already (account_path_recv/4).
left_before_keys(NewAddr, Size, #state{hs = #hs{amp_rx = Rx, amp_tx = Tx}, mig = Mig} = State) ->
    Via = current_via(State),
    Open = open_datagram_cost(State),
    {Earlier, Others} = lists:partition(fun(P) -> is_path(NewAddr, Via, P) end, Mig#mig.alt_paths),
    {Rx0, Tx0} =
        case Earlier of
            [#path_state{bytes_received = R, bytes_sent = T} | _] -> {max(0, R - Size), T};
            [] -> {0, 0}
        end,
    Left = left_path(State#state.remote_addr, Rx, Tx - Open, State),
    keep_left_path(Left, State#state{
        hs = (State#state.hs)#hs{amp_rx = Rx0, amp_tx = Tx0 + Open},
        mig = Mig#mig{alt_paths = Others}
    }).

%% A path the peer left before its address was validated, with what was
%% received from there and sent there.
left_path(Addr, Rx, Tx, State) ->
    #path_state{
        remote_addr = Addr,
        via = current_via(State),
        status = validating,
        bytes_received = Rx,
        bytes_sent = Tx,
        dcid = State#state.dcid,
        peer_dcid = (State#state.mig)#mig.peer_dcid
    }.

open_datagram_cost(#state{hs = #hs{dgram = {_, _, Size, Pad}}}) when Size > 0 ->
    datagram_size(Size, Pad);
open_datagram_cost(_State) ->
    0.

%% RFC 9000 Section 9: a peer that moves before the handshake is
%% confirmed is validated, which takes a 1-RTT PATH_CHALLENGE. The client
%% may not be able to read it before the handshake is complete, so it is sent
%% at once only if that leaves the handshake the room it needs, and again when
%% the handshake is complete (challenge_after_handshake/1). The client has no
%% other CID yet, so the path keeps the current one.
%% Validated says whether the address the peer left was validated.
challenge_handshake_peer(NewAddr, Size, Validated, #state{app_keys = {_, _}} = State0) ->
    {Carried, State} = take_probed_path(NewAddr, Size, State0),
    Mig = State#state.mig,
    Path = Carried#path_state{
        bytes_sent = Carried#path_state.bytes_sent + open_datagram_cost(State),
        dcid = State#state.dcid,
        peer_dcid = Mig#mig.pass_dcid,
        %% Another IP is another path (RFC 9000 Section 9.4), also when the
        %% peer changes its port there before it was validated.
        is_nat_rebinding =
            element(1, NewAddr) =:= element(1, State#state.remote_addr) andalso
                same_network_path(Mig#mig.pending_peer_validation),
        deadline = erlang:monotonic_time(millisecond) + path_validation_deadline(State)
    },
    State1 = State#state{
        remote_addr = NewAddr,
        mig = Mig#mig{
            pending_peer_validation = Path,
            migration_state = validating_peer,
            validated_addr =
                case Validated of
                    true -> validated_addr(Mig, State#state.remote_addr);
                    false -> validated_addr(Mig, none)
                end,
            validated_dcid = validated_dcid(Mig, State#state.dcid),
            validated_peer_dcid = validated_peer_dcid(Mig)
        }
    },
    State2 = left_in_handshake(Validated, Size, State, State1),
    case State2#state.hs of
        #hs{tls_state = ?TLS_HANDSHAKE_COMPLETE} -> challenge_pending_path(State2);
        _ -> challenge_if_room(State2)
    end;
challenge_handshake_peer(
    NewAddr, _Size, _Validated, #state{hs = #hs{address_validated = false}} = State
) ->
    State#state{remote_addr = NewAddr};
challenge_handshake_peer(_NewAddr, _Size, _Validated, State) ->
    State.

%% The peer can probe an address with the packet that moves it there. The
%% path being validated then takes the place of the probed one.
take_probed_path(Addr, Size, #state{mig = Mig} = State) ->
    Via = current_via(State),
    case lists:partition(fun(P) -> is_path(Addr, Via, P) end, Mig#mig.alt_paths) of
        {[Probed | _], Others} ->
            State1 = retire_abandoned_path_cid(
                cancel_probe_timer(Probed), State#state{mig = Mig#mig{alt_paths = Others}}
            ),
            {carried(Probed, Size), State1};
        {[], _} ->
            {new_path(Addr, Size), State}
    end.

%% A path to validate, from the datagram of Size bytes that moved the peer
%% there.
new_path(Addr, Size) ->
    #path_state{remote_addr = Addr, status = validating, bytes_received = Size}.

%% The same for an address the peer probed before: what was sent there still
%% counts for its limit, and it may still answer the challenges it has.
carried(
    #path_state{
        remote_addr = Addr,
        status = Status,
        bytes_sent = Sent,
        bytes_received = Received,
        address_validated = Validated,
        challenge_data = Data,
        old_challenges = Old,
        short_challenges = Short
    },
    Size
) ->
    (new_path(Addr, max(Size, Received)))#path_state{
        bytes_sent = Sent,
        address_validated = Validated orelse Status =:= validated,
        old_challenges = lists:sublist(
            lists:uniq([D || D <- [Data | Short ++ Old], D =/= undefined]), ?MAX_CARRIED_CHALLENGES
        ),
        short_challenges = Short
    }.

%% What is left of a probed path without its CID: nothing is sent there until
%% the peer sends from it again, and then under another one.
count_only(Path) ->
    (cancel_probe_timer(Path))#path_state{
        dcid = undefined,
        dcid_seq = undefined,
        challenge_data = undefined,
        old_challenges = [],
        short_challenges = []
    }.

%% Whether the path being validated differs by its port alone from the one
%% the estimates are of.
same_network_path(#path_state{is_nat_rebinding = PortOnly}) -> PortOnly;
same_network_path(undefined) -> true.

%% The path a peer leaves during the handshake is challenged as well (RFC
%% 9000 Section 9.3.3), once the peer can answer (challenge_after_handshake/1).
left_in_handshake(Validated, Size, Before, #state{mig = Mig} = State) ->
    #state{remote_addr = Addr, hs = Hs, mig = MigBefore} = Before,
    case MigBefore of
        #mig{pending_peer_validation = #path_state{} = Left} ->
            %% Asked again once the client can read it (challenge_left_paths/1).
            keep_left_path(
                Left#path_state{challenge_data = undefined, peer_dcid = MigBefore#mig.peer_dcid},
                State
            );
        _ when Validated ->
            State#state{mig = Mig#mig{old_path_validation = old_path_state(Addr, Before)}};
        _ ->
            Rx = max(0, Hs#hs.amp_rx - Size),
            keep_left_path(left_path(Addr, Rx, Hs#hs.amp_tx, Before), State)
    end.

%% An address the peer left before it was validated goes on as a probed
%% path, with its limit, its CID and the challenge it may still answer.
keep_left_path(#path_state{remote_addr = Addr, via = Via} = Left, State) ->
    Others = [P || P <- alt_paths(State), not is_path(Addr, Via, P)],
    keep_probed_path(Left, Others, State).

%% Challenge the paths left in the handshake, as far as their limits allow: a
%% short challenge is followed by a full one once it is answered.
challenge_left_paths(State) ->
    Unasked = fun
        (#path_state{dcid = undefined}) ->
            false;
        (#path_state{status = validating, challenge_data = undefined, short_challenges = []}) ->
            true;
        (_) ->
            false
    end,
    lists:foldl(fun challenge_left_path/2, State, lists:filter(Unasked, alt_paths(State))).

challenge_left_path(#path_state{remote_addr = Addr, via = Via} = Left0, State) ->
    case challenge_within(path_room(Addr, Via, State), Left0) of
        {_, []} ->
            State;
        {Left, Frames} ->
            Paths = [
                case is_path(Addr, Via, P) of
                    true -> Left;
                    false -> P
                end
             || P <- alt_paths(State)
            ],
            State1 = State#state{mig = (State#state.mig)#mig{alt_paths = Paths}},
            send_path_frames(Addr, Via, Left#path_state.dcid, Frames, State1)
    end.

%% The handshake was completed by what was just read, and it is known where
%% the client is: one that moved with it has its challenges already
%% (challenge_handshake_peer/4).
challenge_completed(
    #state{hs = #hs{tls_state = Before}, remote_addr = Addr},
    #state{
        cfg = #conn_cfg{role = server},
        hs = #hs{tls_state = ?TLS_HANDSHAKE_COMPLETE},
        remote_addr = Addr
    } = State
) when Before =/= ?TLS_HANDSHAKE_COMPLETE ->
    challenge_after_handshake(State);
challenge_completed(_Before, State) ->
    State.

%% The handshake is complete, so the client can read a challenge now. The
%% time to answer starts here. A client that moved before there were keys has
%% only addresses it left to challenge.
challenge_after_handshake(
    #state{
        mig =
            #mig{
                pending_peer_validation = #path_state{status = validating}
            }
    } = State
) ->
    challenge_pending_path(State);
challenge_after_handshake(State) ->
    challenge_left_paths(State).

challenge_pending_path(State) ->
    start_path_validation_timer(challenge_left_paths(probe_old_path(send_new_challenge(State)))).

%% A flight that was sent to the old address may have to go again. The open
%% datagram is part of it, and counts for the new address already.
challenge_if_room(#state{remote_addr = Addr, hs = Hs, cc_state = CCState} = State) ->
    Flight =
        lists:sum(maps:values(Hs#hs.pending_hs_bytes)) +
            max(0, quic_cc:bytes_in_flight(CCState) - open_datagram_cost(State)),
    case path_room(Addr, current_via(State), State) >= 1200 + Flight of
        true -> send_new_challenge(State);
        false -> State
    end.

%% An answer to the one before still counts (RFC 9000 Section 8.2.3).
send_new_challenge(#state{mig = Mig} = State) ->
    #mig{pending_peer_validation = #path_state{remote_addr = Addr} = Path0} = Mig,
    #path_state{challenge_data = Before, old_challenges = Old} = Path0,
    Data = crypto:strong_rand_bytes(8),
    Path = Path0#path_state{
        challenge_data = Data,
        challenge_count = 1,
        old_challenges = [D || D <- [Before], D =/= undefined] ++ Old,
        deadline = erlang:monotonic_time(millisecond) + path_validation_deadline(State)
    },
    State1 = State#state{mig = Mig#mig{pending_peer_validation = Path}},
    send_path_challenge(Addr, Data, Path#path_state.dcid, State1).

largest_received(#state{hs = #hs{pn_initial = I, pn_handshake = H}, pn_app = A}) ->
    {I#pn_space.largest_recv, H#pn_space.largest_recv, A#pn_space.largest_recv}.

%% @doc Detect type of peer address change.
%% Returns same_path, nat_rebinding (port change only), or new_path (IP change).
-spec detect_peer_address_change(
    {inet:ip_address(), inet:port_number()},
    #state{}
) -> same_path | nat_rebinding | new_path.
detect_peer_address_change(PacketAddr, #state{remote_addr = CurrentAddr}) ->
    case PacketAddr of
        CurrentAddr ->
            same_path;
        {IP, _Port} when IP =:= element(1, CurrentAddr) ->
            %% Same IP, different port - NAT rebinding
            nat_rebinding;
        _ ->
            %% Different IP - active migration
            new_path
    end.

%% @doc Handle potential address change from peer.
%% RFC 9000 Section 9: Server must validate new paths before accepting migration.
-spec maybe_handle_address_change(
    {inet:ip_address(), inet:port_number()}
    | {path, term(), {inet:ip_address(), inet:port_number()}},
    non_neg_integer(),
    #state{}
) -> #state{}.
maybe_handle_address_change({path, Via, RemoteAddr}, DataSize, State) ->
    case current_via(State) of
        Via ->
            maybe_handle_address_change(RemoteAddr, DataSize, State);
        _ ->
            maybe_handle_path_change(Via, RemoteAddr, DataSize, State)
    end;
maybe_handle_address_change(
    RemoteAddr,
    _DataSize,
    #state{remote_addr = RemoteAddr, mig = #mig{migration_state = no_dcid}} = State
) ->
    case continued_cid(current_via(State), State) of
        {ok, DCID} -> resume_with_cid(DCID, State);
        none -> State
    end;
maybe_handle_address_change(RemoteAddr, _Data, #state{remote_addr = RemoteAddr} = State) ->
    %% Same address, no change
    State;
%% NOTE: peer_disable_migration does NOT affect handling peer address changes.
%% RFC 9000 Section 18.2: disable_active_migration only means the RECEIVER should
%% not migrate to a new local address. It does NOT mean ignore peer address changes.
%% The check for peer_disable_migration is correctly placed in migrate/1 API only.
maybe_handle_address_change(
    NewAddr,
    DataSize,
    #state{
        mig = #mig{
            migration_state = validating_peer,
            pending_peer_validation = Pending,
            validated_addr = Validated
        }
    } = State
) ->
    Via = current_via(State),
    case is_path(NewAddr, Via, Pending) of
        true ->
            State;
        false when NewAddr =/= Validated, Pending#path_state.via =:= Via ->
            case kept_its_cid(State) andalso has_usable_cid(State#state.dcid, State) of
                true -> moved_on(NewAddr, DataSize, State);
                false -> moved_elsewhere(NewAddr, DataSize, State)
            end;
        false ->
            case back_to_current_validation(State) of
                State -> moved_elsewhere(NewAddr, DataSize, State);
                Back -> maybe_handle_address_change(NewAddr, DataSize, Back)
            end
    end;
maybe_handle_address_change(NewAddr, DataSize, State) ->
    %% New address detected - initiate path validation
    case detect_peer_address_change(NewAddr, State) of
        same_path ->
            State;
        nat_rebinding ->
            initiate_peer_path_validation(NewAddr, true, DataSize, State);
        new_path ->
            maybe_handle_path_change(current_via(State), NewAddr, DataSize, State)
    end.

%% The network moved the peer again before its last address was validated: it
%% is still sent the CID it has there (RFC 9000 Section 9.5).
moved_on(NewAddr, DataSize, #state{mig = #mig{pending_peer_validation = Left} = Mig} = State) ->
    PortOnly = detect_peer_address_change(NewAddr, State) =:= nat_rebinding,
    Moved = initiate_peer_path_validation(
        NewAddr, PortOnly, DataSize, State#state{mig = Mig#mig{pending_peer_validation = undefined}}
    ),
    keep_left_path(pending_as_used(State), port_only_since(Left, Moved)).

%% RFC 9000 Section 9.3.2: a newer packet from another address ends the
%% validation under way. From the validated address it was a spurious
%% migration, otherwise the peer moved again.
moved_elsewhere(
    NewAddr,
    DataSize,
    #state{mig = #mig{validated_addr = none}} = State
) ->
    %% There is no validated address to go back to, so without a CID for the
    %% new one the server stays where it is.
    case maybe_handle_address_change(NewAddr, DataSize, forget_peer_validation(State)) of
        #state{mig = #mig{migration_state = idle, validated_addr = none}} ->
            State;
        Moved ->
            Left = pending_as_used(State),
            keep_left_path(Left, port_only_since(Left, Moved))
    end;
moved_elsewhere(NewAddr, DataSize, State) ->
    maybe_handle_address_change(NewAddr, DataSize, abandon_peer_validation(moved, State)).

%% The path being validated with the CIDs both sides send to there now, which on
%% the path in use can have changed since the peer moved to it.
pending_as_used(#state{dcid = DCID, mig = Mig} = State) ->
    #mig{pending_peer_validation = #path_state{via = Via} = Path, peer_dcid = Used} = Mig,
    case current_via(State) of
        Via -> Path#path_state{dcid = DCID, peer_dcid = Used};
        _ -> Path
    end.

%% Another port at an IP that is not validated yet is still a move to that IP.
port_only_since(
    Left, #state{mig = #mig{pending_peer_validation = #path_state{} = Path} = Mig} = State
) ->
    PortOnly = Path#path_state.is_nat_rebinding andalso same_network_path(Left),
    State#state{
        mig = Mig#mig{pending_peer_validation = Path#path_state{is_nat_rebinding = PortOnly}}
    };
port_only_since(_Left, State) ->
    State.

%% A genuine migration needs a CID that has not been used on another path,
%% or the one bound when the peer probed this path. A client moving to the
%% preferred address may keep its own address, so a change of the local socket
%% alone is a new path too.
maybe_handle_path_change(
    Via,
    NewAddr,
    _DataSize,
    #state{
        mig = #mig{
            migration_state = validating_peer,
            pending_peer_validation = #path_state{remote_addr = NewAddr, via = Via}
        }
    } = State
) ->
    %% This path is being validated already (RFC 9000 Section 9.3).
    State;
maybe_handle_path_change(Via, NewAddr, DataSize, State) ->
    initiate_peer_path_validation(NewAddr, Via, false, DataSize, State).

%% The peer moves to the preferred address while the address we send to is
%% being validated. That one stays in use until the new path validates (RFC
%% 9000 Section 9.6.2), so it keeps its challenge, and its limit, among the
%% other paths.
keep_current_validation(
    Via,
    #state{
        remote_addr = Addr,
        mig = #mig{
            migration_state = validating_peer,
            pending_peer_validation = #path_state{remote_addr = Addr, via = Current}
        }
    } = State
) when Via =/= Current ->
    Others = [P || P <- alt_paths(State), not is_path(Addr, Current, P)],
    keep_probed_path(pending_as_used(State), Others, State);
keep_current_validation(_Via, State) ->
    State.

%% The peer is heard again where it came from, so its move to another of our
%% sockets ends. The path in use goes on with its own validation, if it has one.
back_to_current_validation(#state{remote_addr = Addr, mig = Mig} = State) ->
    #mig{pending_peer_validation = Other, alt_paths = Paths} = Mig,
    Via = current_via(State),
    case lists:partition(fun(P) -> is_path(Addr, Via, P) end, Paths) of
        {[#path_state{status = validating} = Current | _], Others} when
            Other#path_state.via =/= Via
        ->
            retire_abandoned_path_cid(Other, State#state{
                mig = Mig#mig{pending_peer_validation = Current, alt_paths = Others}
            });
        _ ->
            State
    end.

%% The preferred-address socket the current path sends through,
%% `undefined' for the listening socket.
current_via(#state{mig = #mig{main_sock = undefined}}) -> undefined;
current_via(#state{socket = Socket}) -> Socket.

%% Move sending to the socket of the path. The batch built for the old
%% socket goes out first; a preferred-address socket is written directly. There
%% is no way back to the listening socket (at_left_address/1).
use_via(Via, State0) ->
    case current_via(State0) of
        Via ->
            State0;
        _ ->
            State = flush_socket_batch(State0),
            Mig = State#state.mig,
            case Mig#mig.main_sock of
                undefined ->
                    State#state{
                        socket = Via,
                        socket_state = undefined,
                        mig = Mig#mig{main_sock = {State#state.socket, State#state.socket_state}}
                    };
                {_, _} ->
                    State#state{socket = Via}
            end
    end.

%% Whether the peer still sends to the CID of ours it used on the path in use:
%% the network moved it, or nothing did.
kept_its_cid(#state{mig = #mig{peer_dcid = Used, pass_dcid = Pass}}) -> Used =:= Pass.

%% The exception of RFC 9000 Section 9.5: packets from a new address that carry
%% the CID of ours the peer used on an earlier path are answered under the CID it
%% had there, as long as they come in on the same local address. That is mostly
%% the path in use, but the peer can also have been moved from one it had
%% probed, or that is being validated, or that the server gave up.
continued_cid(Via, #state{dcid = DCID, mig = Mig} = State) ->
    #mig{
        pending_peer_validation = Pending, alt_paths = Paths, peer_dcid = Used, pass_dcid = Pass
    } = Mig,
    Elsewhere = [
        {V, U, D}
     || #path_state{remote_addr = A, via = V, peer_dcid = U, dcid = D} <- [Pending | Paths],
        not on_path(A, V, State)
    ],
    case
        [
            D
         || {V, U, D} <- [{current_via(State), Used, DCID} | Elsewhere],
            {V, U} =:= {Via, Pass},
            has_usable_cid(D, State)
        ]
    of
        [Continued | _] -> {ok, Continued};
        [] -> none
    end.

usable_cid(DCID, State) ->
    case has_usable_cid(DCID, State) of
        true -> {ok, DCID};
        false -> none
    end.

%% Count what arrives from the address being validated, which raises
%% what may be sent to it.
account_path_recv(
    Addr,
    Via,
    Size,
    #state{
        mig =
            #mig{
                pending_peer_validation =
                    #path_state{remote_addr = Addr, via = Via, bytes_received = Rx} =
                        Path
            } = Mig
    } = State
) ->
    release_held(State#state{
        mig = Mig#mig{
            pending_peer_validation = Path#path_state{bytes_received = Rx + Size}, pass_rx = Size
        }
    });
account_path_recv(Addr, Via, Size, #state{cfg = #conn_cfg{role = server}, mig = Mig} = State) ->
    case lists:partition(fun(P) -> is_path(Addr, Via, P) end, Mig#mig.alt_paths) of
        {[#path_state{bytes_received = Rx} = Path | Rest], Others} ->
            Paths = [Path#path_state{bytes_received = Rx + Size} | Rest ++ Others],
            State1 = State#state{mig = Mig#mig{alt_paths = Paths}},
            case on_path(Addr, Via, State) of
                true -> release_held(State1);
                false -> State1
            end;
        {[], _} ->
            case on_path(Addr, Via, State) of
                true -> State;
                false -> State#state{mig = Mig#mig{pass_rx = Size}}
            end
    end;
account_path_recv(_Addr, _Via, _Size, State) ->
    State.

on_path(Addr, Via, #state{remote_addr = Addr} = State) -> Via =:= current_via(State);
on_path(_Addr, _Via, _State) -> false.

%% RFC 9000 Sections 8 and 9.3.1: until a peer address is validated, a
%% server sends it at most three times what it received from it.
path_room(Addr, Via, #state{
    cfg = #conn_cfg{role = server},
    mig = #mig{
        pending_peer_validation = #path_state{
            remote_addr = Addr,
            via = Via,
            status = validating,
            address_validated = false,
            bytes_sent = Tx,
            bytes_received = Rx
        }
    }
}) ->
    max(0, 3 * Rx - Tx);
path_room(Addr, Via, #state{cfg = #conn_cfg{role = server}, mig = #mig{alt_paths = Paths}}) ->
    case
        [
            P
         || #path_state{status = St, address_validated = false} = P <- Paths,
            St =/= validated,
            is_path(Addr, Via, P)
        ]
    of
        [#path_state{bytes_sent = Tx, bytes_received = Rx} | _] -> max(0, 3 * Rx - Tx);
        [] -> infinity
    end;
path_room(_Addr, _Via, _State) ->
    infinity.

%% What may still go to the address in use: every datagram counts, those of
%% the handshake and 1-RTT ones (RFC 9000 Section 8).
amp_room(#state{mig = #mig{migration_state = idle}} = State) ->
    hs_room(State);
amp_room(#state{mig = #mig{migration_state = no_dcid}}) ->
    0;
amp_room(#state{remote_addr = Addr} = State) ->
    room_to(Addr, current_via(State), State).

%% The limit of the path, and the one of a client that has not been validated
%% in the handshake yet.
room_to(Addr, Via, State) ->
    min(hs_room(State), path_room(Addr, Via, State)).

charge_pending_path(Addr, Via, Size, #state{mig = Mig} = State) ->
    case Mig#mig.pending_peer_validation of
        #path_state{remote_addr = Addr, via = Via, bytes_sent = Tx} = Path ->
            State#state{
                mig = Mig#mig{pending_peer_validation = Path#path_state{bytes_sent = Tx + Size}}
            };
        _ ->
            State
    end.

%% Whether a 1-RTT datagram of Size goes out now or is held. Once one
%% is held the rest queue behind it, keeping the send order.
must_hold(_Size, infinity, _State) -> false;
must_hold(Size, Room, #state{mig = #mig{held = Held}}) -> Held =/= [] orelse Size > Room.

%% Account for a 1-RTT datagram the send path sealed while the current
%% address is unvalidated: charged when sent, kept when held.
note_amp_send(_Packet, _Size, infinity, _Held, State) ->
    State;
note_amp_send(Packet, _Size, _Room, true, #state{mig = #mig{held = Held} = Mig} = State) ->
    case length(Held) < ?MAX_HELD_DATAGRAMS of
        true -> State#state{mig = Mig#mig{held = [Packet | Held]}};
        %% Already tracked as sent, so loss detection resends what it carried.
        false -> State
    end;
note_amp_send(_Packet, Size, _Room, false, #state{remote_addr = Addr} = State) ->
    charge_path(Addr, current_via(State), Size, State).

%% Count a 1-RTT datagram for each limit it falls under.
charge_path(Addr, Via, Size, State) ->
    charge_pending_path(
        Addr, Via, Size, update_path_bytes_sent(Addr, Via, Size, amp_charge(Size, State))
    ).

%% Send held datagrams, oldest first, as far as the limit allows; all of
%% them once the address is validated or given up.
release_held(#state{mig = #mig{held = []}} = State) ->
    State;
release_held(#state{mig = Mig} = State) ->
    release_held(lists:reverse(Mig#mig.held), amp_room(State), State#state{mig = Mig#mig{held = []}}).

release_held([], _Room, State) ->
    State;
release_held([Packet | Rest] = Held, Room, State0) ->
    Size = byte_size(Packet),
    case Room =:= infinity orelse Size =< Room of
        true ->
            State1 = send_held(Packet, State0),
            State = note_amp_send(Packet, Size, Room, false, State1),
            release_held(Rest, sub_room(Room, Size), State);
        false ->
            Mig = State0#state.mig,
            State0#state{mig = Mig#mig{held = lists:reverse(Held)}}
    end.

sub_room(infinity, _Size) -> infinity;
sub_room(Room, Size) -> Room - Size.

send_held(Packet, State) ->
    case do_socket_send(Packet, State) of
        {ok, undefined} -> State;
        {ok, SocketState} -> State#state{socket_state = SocketState};
        {error, _, SocketState} -> State#state{socket_state = SocketState};
        {error, _} -> State
    end.

%% @doc Initiate path validation for peer's new address.
%% RFC 9000 Section 8.2: Send PATH_CHALLENGE to validate the new path.
%% RFC 9000 Section 9.3.2: Also probe the old path to defend against spoofing.
-spec initiate_peer_path_validation(
    {inet:ip_address(), inet:port_number()},
    boolean(),
    non_neg_integer(),
    #state{}
) -> #state{}.
initiate_peer_path_validation(NewAddr, IsNATRebinding, DataSize, State) ->
    initiate_peer_path_validation(NewAddr, current_via(State), IsNATRebinding, DataSize, State).

%% Without a CID to send there nothing changes: the peer is followed once it
%% gives one (RFC 9000 Section 9.3).
initiate_peer_path_validation(NewAddr, Via, IsNATRebinding, DataSize, State) ->
    {Probed, Others} = lists:partition(fun(P) -> is_path(NewAddr, Via, P) end, alt_paths(State)),
    case cid_to_follow_with(Probed, Others, NewAddr, Via, IsNATRebinding, State) of
        none ->
            evict_oldest_probed_path(State);
        {ok, DCID, Seq, State0} ->
            %% The entry of the new path goes first: it can share its CID with the
            %% path that is replaced, which is then the last to have it.
            State1 = State0#state{mig = (State0#state.mig)#mig{alt_paths = Others}},
            State2 = drop_replaced_path(DCID, keep_current_validation(Via, State1)),
            follow_to_path(Probed, NewAddr, Via, IsNATRebinding, DataSize, DCID, Seq, State2)
    end.

%% A path the peer probed first has its CID already, unless it shares the one
%% of another path: that takes a peer that kept its own.
cid_to_follow_with(
    [#path_state{dcid = DCID, dcid_seq = Seq} | _], Others, Addr, Via, PortOnly, State
) ->
    Shared = lists:member(
        DCID, path_cids(State#state{mig = (State#state.mig)#mig{alt_paths = Others}})
    ),
    case has_usable_cid(DCID, State) andalso (DCID =:= <<>> orelse not Shared) of
        true -> {ok, DCID, Seq, State};
        false -> path_cid_for(Addr, Via, PortOnly, State)
    end;
cid_to_follow_with([], _Others, Addr, Via, PortOnly, State) ->
    path_cid_for(Addr, Via, PortOnly, State).

follow_to_path([Found | _], NewAddr, Via, IsNATRebinding, DataSize, DCID, Seq, State) ->
    Probed = (cancel_probe_timer(Found))#path_state{dcid = DCID, dcid_seq = Seq},
    #path_state{status = Status, peer_dcid = Answered} = Probed,
    case
        Status =:= validated andalso Via =/= current_via(State) andalso
            Answered =:= (State#state.mig)#mig.pass_dcid
    of
        true ->
            %% The peer already answered our challenge on this path. The one it
            %% leaves is still challenged (RFC 9000 Section 9.3.3).
            Mig = State#state.mig,
            handle_peer_path_validated(
                Probed#path_state{via = Via, peer_dcid = Mig#mig.pass_dcid},
                probe_old_path(State#state{mig = Mig#mig{old_path_validation = path_in_use(State)}})
            );
        false ->
            Path = (carried(Probed, DataSize))#path_state{remote_addr = NewAddr},
            start_peer_path_validation(Path, Via, IsNATRebinding, DCID, Seq, State)
    end;
follow_to_path([], NewAddr, Via, IsNATRebinding, DataSize, DCID, Seq, State) ->
    start_peer_path_validation(
        new_path(NewAddr, DataSize), Via, IsNATRebinding, DCID, Seq, State
    ).

has_usable_cid(DCID, State) ->
    DCID =/= undefined andalso quic_cid:usable(State#state.cid_pool_state, DCID).

%% A probed path that shared the CID in use, or got no replacement, can hold
%% one the peer has retired since (RFC 9000 Section 5.1.2).
with_usable_cid(#path_state{remote_addr = Addr, dcid = DCID} = Path, State) ->
    case has_usable_cid(DCID, State) of
        true ->
            {Path, State};
        false when State#state.dcid =:= <<>> ->
            {Path#path_state{dcid = <<>>, dcid_seq = undefined}, State};
        false ->
            case bind_path_cid(Addr, State) of
                {ok, State1, New, Seq} -> {Path#path_state{dcid = New, dcid_seq = Seq}, State1};
                none -> none
            end
    end.

%% The peer moves again before it answered on another socket than the one in
%% use: that path ends here, and its CID with it.
drop_replaced_path(
    NewDCID,
    #state{
        dcid = Current,
        mig = #mig{pending_peer_validation = #path_state{via = Via, dcid = DCID} = Path} = Mig
    } = State
) when DCID =/= Current ->
    case current_via(State) of
        Via ->
            State;
        _ ->
            Dropped = State#state{mig = Mig#mig{pending_peer_validation = undefined}},
            case DCID of
                NewDCID -> Dropped;
                _ -> retire_abandoned_path_cid(Path, Dropped)
            end
    end;
drop_replaced_path(_NewDCID, State) ->
    State.

start_peer_path_validation(
    #path_state{remote_addr = NewAddr} = Path, Via, IsNATRebinding, NewDCID, NewSeq, State
) ->
    %% Create path state for the new address
    NewChallengeData = crypto:strong_rand_bytes(8),
    NewPathState = Path#path_state{
        challenge_data = NewChallengeData,
        challenge_count = 1,
        dcid = NewDCID,
        dcid_seq = NewSeq,
        peer_dcid = (State#state.mig)#mig.pass_dcid,
        is_nat_rebinding = IsNATRebinding,
        via = Via,
        deadline = erlang:monotonic_time(millisecond) + path_validation_deadline(State)
    },

    %% RFC 9000 Section 9.3.2: Also probe the old path to defend against spoofing
    %% An attacker on-path could copy a packet with spoofed source address
    OldAddr = State#state.remote_addr,
    OldPathState =
        case State#state.mig of
            #mig{validated_addr = undefined} -> old_path_state(OldAddr, State);
            %% That one was not validated: it goes on as a probed path, with
            %% the challenge it has (moved_on/3, moved_elsewhere/3).
            #mig{validated_addr = none} -> undefined;
            #mig{validated_addr = Last, validated_dcid = DCID} -> old_path_state(Last, DCID, State)
        end,

    %% RFC 9000 §9.3: follow the highest-numbered non-probing packet
    %% immediately (the caller gates on non-probing) and validate in the
    %% background. Waiting for PATH_RESPONSE before moving the data path
    %% stalls the connection for a full validation round trip per
    %% rebinding; under frequent NAT rebinds the old binding is already
    %% dead and everything sent there is lost, so the transfer dies on
    %% idle timeout. Until the address validates, path_room/3 limits what
    %% it is sent.
    case Via =:= current_via(State) of
        true ->
            %% Data follows under the new path's CID at once: the old one
            %% must not go to a second address (RFC 9000 Section 9.5).
            Mig = State#state.mig,
            State1 = State#state{
                remote_addr = NewAddr,
                dcid = NewDCID,
                cid_pool_state = quic_cid:reserve(
                    State#state.cid_pool_state, OldAddr, State#state.dcid
                ),
                mig = Mig#mig{
                    pending_peer_validation = NewPathState,
                    old_path_validation = OldPathState,
                    migration_state = validating_peer,
                    validated_addr = validated_addr(Mig, OldAddr),
                    validated_dcid = validated_dcid(Mig, State#state.dcid),
                    validated_peer_dcid = validated_peer_dcid(Mig),
                    %% Loss recovery repeats what was held under another CID.
                    held =
                        case NewDCID =:= State#state.dcid of
                            true -> Mig#mig.held;
                            false -> []
                        end
                }
            },
            %% Send PATH_CHALLENGE to both addresses, each under its own path's CID
            State2 = send_path_challenge_to_addr(NewAddr, NewChallengeData, NewDCID, State1),
            start_path_validation_timer(probe_old_path(State2));
        false ->
            %% RFC 9000 Section 9.6.2: a client moving to the preferred
            %% address is answered from the original one until the new
            %% path is validated. That one is challenged too (Section
            %% 9.3.3), unless it has a challenge to answer already.
            State1 = State#state{
                mig = (State#state.mig)#mig{
                    pending_peer_validation = NewPathState,
                    old_path_validation = path_in_use(State),
                    migration_state = validating_peer
                }
            },
            State2 = send_path_challenge_to_addr(NewAddr, NewChallengeData, NewDCID, State1),
            start_path_validation_timer(probe_old_path(State2))
    end.

%% To challenge the path in use, or undefined while it is being validated
%% (keep_current_validation/2).
path_in_use(#state{remote_addr = Addr} = State) ->
    case
        [
            P
         || #path_state{status = validating} = P <- alt_paths(State),
            is_path(Addr, current_via(State), P)
        ]
    of
        [] -> old_path_state(Addr, State);
        _ -> undefined
    end.

validated_addr(#mig{validated_addr = undefined}, Addr) -> Addr;
validated_addr(#mig{validated_addr = Addr}, _) -> Addr.

validated_dcid(#mig{validated_dcid = undefined}, DCID) -> DCID;
validated_dcid(#mig{validated_dcid = DCID}, _) -> DCID.

%% The CID of ours the peer used there.
validated_peer_dcid(#mig{validated_dcid = undefined, peer_dcid = Used}) -> Used;
validated_peer_dcid(#mig{validated_peer_dcid = Used}) -> Used.

%% The CID for a path that has none. One the peer has not been sent yet, or by
%% the exception of RFC 9000 Section 9.5 the one it had (continued_cid/2): that
%% comes first for a change of port alone, which is what a NAT does. A
%% zero-length CID goes on every path (Section 5.1.1).
path_cid_for(_Addr, _Via, _PortOnly, #state{dcid = <<>>} = State) ->
    {ok, <<>>, undefined, State};
path_cid_for(Addr, Via, PortOnly, State) ->
    case {continued_cid(Via, State), PortOnly} of
        {{ok, DCID}, true} ->
            {ok, DCID, undefined, State};
        {Continued, _} ->
            case {bind_path_cid(Addr, State), Continued} of
                {{ok, State1, DCID, Seq}, _} -> {ok, DCID, Seq, State1};
                {none, {ok, DCID}} -> {ok, DCID, undefined, State};
                {none, none} -> none
            end
    end.

%% RFC 9000 Section 8.2.1: an old address whose challenge is unanswered
%% and within the retry interval is not challenged again.
old_path_state(Addr, #state{dcid = DCID} = State) ->
    old_path_state(Addr, DCID, State).

old_path_state(Addr, DCID, #state{mig = #mig{old_path_probe = Probe}} = State) ->
    Via = current_via(State),
    Since = erlang:monotonic_time(millisecond) - path_validation_timeout(State),
    case Probe of
        {SentAt, #path_state{remote_addr = Addr, via = Via} = Path} when SentAt > Since ->
            Path;
        _ ->
            #path_state{
                remote_addr = Addr,
                status = validating,
                challenge_data = crypto:strong_rand_bytes(8),
                dcid = DCID,
                via = Via
            }
    end.

%% RFC 9000 Section 9.3.3 requires it, so like a PTO probe it is sent
%% whatever the window says, and counts as in flight. A failed send is
%% tried again while the validation lasts. Tracked with its PADDING, so
%% that losing it is no congestion signal (Section 9.4).
probe_old_path(
    #state{
        pn_app = PNSpace,
        mig = #mig{
            old_path_validation =
                #path_state{
                    challenge_count = 0,
                    remote_addr = Addr,
                    via = Via,
                    challenge_data = Data,
                    dcid = DCID
                } = Path
        }
    } = State0
) ->
    Frames = [{path_challenge, Data}, padding],
    case 1200 =< hs_room(State0) andalso send_path_frames(Addr, Via, DCID, Frames, true, State0) of
        false ->
            State0;
        #state{pn_app = PNSpace} ->
            State0;
        #state{mig = Mig} = State ->
            Sent = Path#path_state{challenge_count = 1, bytes_sent = 1200},
            State#state{
                mig = Mig#mig{
                    old_path_validation = Sent,
                    old_path_probe = {erlang:monotonic_time(millisecond), Sent}
                }
            }
    end;
probe_old_path(State) ->
    State.

%% @doc Send PATH_CHALLENGE to a specific address for peer validation.
%% Similar to send_path_challenge but used for validating peer's new address.
-spec send_path_challenge_to_addr(
    {inet:ip_address(), inet:port_number()},
    binary(),
    binary(),
    #state{}
) -> #state{}.
send_path_challenge_to_addr(Addr, ChallengeData, DCID, State) ->
    %% The challenge leaves from the socket of the path it probes.
    Via =
        case (State#state.mig)#mig.pending_peer_validation of
            #path_state{via = V} -> V;
            undefined -> current_via(State)
        end,
    send_path_challenge(Addr, ChallengeData, DCID, Via, State).

%% RFC 9000 Section 8.2.4: three times the larger of the current PTO and
%% that of the new path, computed from kInitialRtt.
path_validation_deadline(#state{loss_state = undefined}) ->
    3 * ?PATH_VALIDATION_INITIAL_PTO;
path_validation_deadline(#state{loss_state = LossState}) ->
    3 *
        max(
            quic_loss:base_pto(LossState),
            quic_loss:initial_path_pto(LossState, ?K_INITIAL_RTT)
        ).

%% @doc Start the timer for the next PATH_CHALLENGE retry.
%% RFC 9000 Section 8.2.4: Use PTO-based timeout for path validation.
%% Uses a token to correlate timeout messages with specific validation attempts,
%% allowing stale timeouts from canceled validations to be ignored.
-spec start_path_validation_timer(#state{}) -> #state{}.
start_path_validation_timer(
    #state{mig = #mig{path_validation_timer = OldTimer}} = State
) ->
    %% Cancel any existing timer
    cancel_timer(OldTimer),
    Timeout = path_retry_interval(State),
    %% Use same token for both message and state - enables stale timeout detection
    ValidationToken = make_ref(),
    TimerRef = erlang:send_after(Timeout, self(), {path_validation_timeout, ValidationToken}),
    State#state{
        mig = (State#state.mig)#mig{
            path_validation_timer = TimerRef,
            path_validation_token = ValidationToken
        }
    }.

%% Challenges are resent with backoff until the deadline.
path_retry_interval(
    #state{mig = #mig{pending_peer_validation = #path_state{challenge_count = N, deadline = D}}} =
        State
) when D =/= undefined ->
    Left = D - erlang:monotonic_time(millisecond),
    max(1, min(path_validation_timeout(State) bsl (N - 1), Left));
path_retry_interval(State) ->
    path_validation_timeout(State).

%% @doc Handle path validation timeout.
%% RFC 9000 Section 8.2.4: Validation fails after timeout, stay on current path.
-spec handle_path_validation_timeout(#state{}) -> {keep_state, #state{}} | no_validated_address.
handle_path_validation_timeout(#state{mig = #mig{pending_peer_validation = PathState}} = State) ->
    %% Mark path as failed, stay on current path
    case keep_validating(PathState) of
        true when PathState#path_state.status =:= validated ->
            {keep_state, start_path_validation_timer(State)};
        true ->
            #path_state{challenge_count = Count, challenge_data = Sent, old_challenges = Old} =
                PathState,
            ChallengeData = crypto:strong_rand_bytes(8),
            NewPathState = PathState#path_state{
                challenge_data = ChallengeData,
                challenge_count = Count + 1,
                old_challenges = [Sent | Old]
            },
            State1 = State#state{
                mig = (State#state.mig)#mig{pending_peer_validation = NewPathState}
            },
            State2 = send_path_challenge_to_addr(
                PathState#path_state.remote_addr,
                ChallengeData,
                PathState#path_state.dcid,
                State1
            ),
            State3 = start_path_validation_timer(probe_old_path(State2)),
            {keep_state, State3};
        false when (State#state.mig)#mig.validated_addr =:= none ->
            no_validated_address;
        false ->
            {keep_state, abandon_peer_validation(State)}
    end.

keep_validating(#path_state{deadline = D}) when D =/= undefined ->
    erlang:monotonic_time(millisecond) < D;
keep_validating(#path_state{challenge_count = Count}) ->
    Count < 3;
keep_validating(undefined) ->
    false.

%% Give up the path being validated and go back to the last validated
%% address (RFC 9000 Section 9.3.2). A CID that has appeared on a path is
%% spent: it is retired rather than returned to the pool (Section 9.5).
abandon_peer_validation(State) ->
    abandon_peer_validation(timed_out, State).

%% Why it ends: the peer did not answer in time, or it has moved from there.
abandon_peer_validation(Why, #state{mig = Mig} = State) ->
    cancel_timer(Mig#mig.path_validation_timer),
    RemoteAddr =
        case Mig#mig.validated_addr of
            undefined -> State#state.remote_addr;
            Validated -> Validated
        end,
    {DCID, Next} =
        case cid_to_go_back_with(State) of
            {ok, CID} -> {CID, idle};
            none -> {validated_dcid(Mig, State#state.dcid), no_dcid}
        end,
    %% Datagrams held under the abandoned path's CID are not sent to the
    %% old address; loss recovery repeats what they carried.
    Held =
        case DCID =:= State#state.dcid of
            true -> Mig#mig.held;
            false -> []
        end,
    State1 = State#state{
        remote_addr = RemoteAddr,
        dcid = DCID,
        mig = Mig#mig{
            held = Held,
            pending_peer_validation = undefined,
            old_path_validation = undefined,
            validated_addr = undefined,
            validated_dcid = undefined,
            peer_dcid = validated_peer_dcid(Mig),
            migration_state = Next,
            path_validation_timer = undefined,
            path_validation_token = undefined
        }
    },
    release_held(
        case Mig#mig.validated_addr of
            undefined -> leave_path(Why, Next, State, State1);
            _ -> drop_probe_of_current(leave_path(Why, Next, State, State1))
        end
    ).

%% A peer that has moved is not at the address given up any more. The CID used
%% until now can have been on other paths too, before one with a CID of its own
%% was validated.
leave_path(moved, idle, #state{dcid = Left, mig = Mig}, #state{dcid = DCID} = State) ->
    retire_left_dcids(
        [Left], [DCID], retire_abandoned_path_cid(Mig#mig.pending_peer_validation, State)
    );
%% One that did not answer in time can be there still, and may have no other CID
%% to give: the paths given up keep theirs until the peer is heard at the address
%% the server is back at (forget_failed_paths/1). So does the path of the only
%% CID the peer left.
leave_path(Why, _Next, #state{dcid = Left} = Before, #state{dcid = DCID} = State) ->
    Failed = (cancel_probe_timer(pending_as_used(Before)))#path_state{
        status = failed, challenge_data = undefined, old_challenges = [], short_challenges = []
    },
    Paths = [
        case P of
            #path_state{dcid = Left} when Left =/= DCID ->
                (cancel_probe_timer(P))#path_state{status = failed, challenge_data = undefined};
            _ ->
                P
        end
     || P <- alt_paths(State)
    ],
    State1 = State#state{
        cid_pool_state = quic_cid:reserve(
            State#state.cid_pool_state, Failed#path_state.remote_addr, Left
        ),
        mig = (State#state.mig)#mig{alt_paths = Paths}
    },
    case Failed of
        #path_state{dcid = DCID} ->
            State1;
        #path_state{dcid = Own} when Own =/= Left, Why =:= moved ->
            retire_abandoned_path_cid(Failed, State1);
        _ ->
            keep_left_path(Failed, State1)
    end.

%% The peer sends from the address in use, so it is on none of the paths given
%% up. Their CIDs are retired, and it can give others for them.
forget_failed_paths(#state{mig = #mig{migration_state = idle} = Mig} = State) ->
    case lists:partition(fun(P) -> P#path_state.status =:= failed end, Mig#mig.alt_paths) of
        {[], _} ->
            State;
        {Failed, Others} ->
            lists:foldl(
                fun retire_abandoned_path_cid/2,
                State#state{mig = Mig#mig{alt_paths = Others}},
                Failed
            )
    end;
forget_failed_paths(State) ->
    State.

%% One the peer has not been sent at another address (RFC 9000 Section 9.5).
%% The one in use serves when the peer sent to the same CID of ours from both
%% addresses, as when the network moved it, or someone made it look so. A packet
%% that brings the server back has to carry that one too.
cid_to_go_back_with(#state{dcid = InUse, cid_pool_state = Pool, mig = Mig} = State) ->
    case quic_cid:dcid_to_go_back_to(Pool, validated_dcid(Mig, InUse), InUse) of
        {ok, _} = Found ->
            Found;
        none ->
            #mig{peer_dcid = Used, pass_dcid = Pass} = Mig,
            case validated_peer_dcid(Mig) =:= Used andalso lists:member(Pass, [undefined, Used]) of
                true -> usable_cid(InUse, State);
                false -> none
            end
    end.

%% The peer gave a CID for the address the server is back at, or sends from
%% there to the CID of ours it used where it has one. What was held is sealed
%% under the old CID. The PING makes the peer say what it is missing.
resume_with_cid(DCID, #state{mig = Mig} = State) ->
    send_frame(ping, State#state{dcid = DCID, mig = Mig#mig{migration_state = idle, held = []}}).

%% The address in use is validated: an entry the peer left by probing from it
%% meanwhile would limit it again.
drop_probe_of_current(#state{remote_addr = Addr, mig = Mig} = State) ->
    Via = current_via(State),
    {Probes, Others} = lists:partition(
        fun(P) -> is_path(Addr, Via, P) end, Mig#mig.alt_paths
    ),
    lists:foldl(
        fun(P, S) -> retire_abandoned_path_cid(cancel_probe_timer(P), S) end,
        State#state{mig = Mig#mig{alt_paths = Others}},
        Probes
    ).

%% The validation of a path the peer left before any of its addresses was
%% validated. What was held for that path is not sent: loss recovery
%% repeats what it carried. Sends nothing, as the caller may go back to the
%% state it had; keep_left_path/2 follows once the peer has moved.
forget_peer_validation(#state{mig = Mig} = State) ->
    State#state{
        dcid =
            case cid_to_go_back_with(State) of
                {ok, DCID} -> DCID;
                none -> validated_dcid(Mig, State#state.dcid)
            end,
        mig = Mig#mig{
            held = [],
            pending_peer_validation = undefined,
            old_path_validation = undefined,
            validated_dcid = undefined,
            peer_dcid = validated_peer_dcid(Mig),
            migration_state = idle
        }
    }.

%% @doc Handle PATH_RESPONSE frame.
%% Validates the response against pending challenges.
%% RFC 9000 Section 9.6: Auto-migrate to preferred address on validation success.
%% RFC 9000 Section 9.3.2: Check both new and old path for anti-spoofing defense.
handle_path_response(ResponseData, State) ->
    %% Validation matches on the 64-bit challenge data carried in an
    %% AEAD-protected packet, so off-path forgery is infeasible. RFC 9000
    %% Section 8.2.3: a response received on any path validates the path the
    %% challenge was sent on.
    %% First check if this is a response to peer address validation (server validating client)
    case check_peer_validation_response(ResponseData, State) of
        {new_path_validated, PendingPath, State1} ->
            %% New path validated - check migration decision
            decide_migration_after_new_path_validated(PendingPath, State1);
        {old_path_validated, State1} ->
            %% Old path validated - confirms peer is real (anti-spoofing)
            %% Wait for new path validation or timeout
            State1;
        {address_validated, State1} ->
            release_held(State1);
        no_match ->
            handle_alt_path_response(ResponseData, forget_answered_probe(ResponseData, State))
    end.

%% An answer that arrives after the validation it belonged to has ended.
forget_answered_probe(
    Data, #state{mig = #mig{old_path_probe = {_, #path_state{challenge_data = Data}}} = Mig} = State
) ->
    State#state{mig = Mig#mig{old_path_probe = undefined}};
forget_answered_probe(_Data, State) ->
    State.

handle_alt_path_response(ResponseData, State) ->
    case
        lists:partition(
            fun(#path_state{short_challenges = Short}) -> lists:member(ResponseData, Short) end,
            alt_paths(State)
        )
    of
        {[Path | _], Others} ->
            release_held(check_alt_path_mtu(Path, Others, State));
        {[], _} ->
            %% Check alt_paths (client validating paths)
            case find_path_by_challenge(ResponseData, (State#state.mig)#mig.alt_paths) of
                {ok, PathState, OtherPaths} ->
                    %% Mark path as validated
                    ValidatedPath = (answered_path(
                        cancel_probe_timer(PathState), State
                    ))#path_state{
                        status = validated,
                        challenge_data = undefined
                    },
                    State1 = State#state{
                        mig = (State#state.mig)#mig{alt_paths = [ValidatedPath | OtherPaths]}
                    },
                    case
                        ValidatedPath#path_state.dcid =:= State#state.dcid andalso
                            (State#state.cfg)#conn_cfg.role =:= client
                    of
                        true ->
                            %% The path quic:migrate/1 moved to.
                            maybe_send_pmtu_probe(reset_path_estimates(State1));
                        false ->
                            maybe_migrate_to_preferred_address(
                                ValidatedPath,
                                left_path_validated(
                                    ValidatedPath, current_path_validated(ValidatedPath, State1)
                                )
                            )
                    end;
                not_found ->
                    %% Check current path (if we sent challenge on current path)
                    case State#state.current_path of
                        #path_state{challenge_data = ResponseData} = CurrentPath ->
                            ValidatedPath = CurrentPath#path_state{
                                status = validated,
                                challenge_data = undefined
                            },
                            State#state{current_path = ValidatedPath};
                        _ ->
                            %% Unknown response, ignore
                            State
                    end
            end
    end.

%% The address a server sends to validated while the preferred address was
%% being validated (keep_current_validation/2): it is the one to go back to.
current_path_validated(
    #path_state{remote_addr = Addr, via = Via} = Path,
    #state{cfg = #conn_cfg{role = server}, mig = Mig} = State
) ->
    case on_path(Addr, Via, State) andalso Mig#mig.validated_addr =/= undefined of
        true ->
            OldDCID = validated_dcid(Mig, State#state.dcid),
            State1 = State#state{
                mig = Mig#mig{validated_addr = undefined, validated_dcid = undefined}
            },
            State2 = retire_replaced_dcid(OldDCID, State#state.dcid, State1),
            release_held(new_path_estimates(same_network_path(Path), State2));
        false ->
            State
    end;
current_path_validated(_Path, State) ->
    State.

%% Another path than the one in use has answered while no address was
%% validated, or one the peer moved on from has (moved_on/3): that is the last
%% validated one now, to go back to under its CID (RFC 9000 Section 9.3.2). The CID it replaces is not needed any more.
%% At another IP than the one in use, congestion control and RTT start anew
%% (Section 9.4).
left_path_validated(
    #path_state{remote_addr = Addr, via = Via} = Path,
    #state{dcid = Used, mig = #mig{validated_addr = Validated, alt_paths = Paths} = Mig} = State
) when Validated =:= none; Validated =/= undefined, Path#path_state.deadline =/= undefined ->
    case Via =:= current_via(State) of
        true ->
            DCID = Path#path_state.dcid,
            State1 = State#state{
                mig = Mig#mig{
                    validated_addr = Addr,
                    validated_dcid = DCID,
                    validated_peer_dcid = Path#path_state.peer_dcid,
                    alt_paths = [P || P <- Paths, not is_path(Addr, Via, P)]
                }
            },
            State2 = retire_left_dcids([validated_dcid(Mig, Used)], [DCID, Used], State1),
            SamePath =
                element(1, Addr) =:= element(1, State#state.remote_addr) andalso
                    same_network_path(Mig#mig.pending_peer_validation),
            new_path_estimates(SamePath, State2);
        false ->
            State
    end;
left_path_validated(_Path, State) ->
    State.

%% @doc Check if PATH_RESPONSE matches new or old path validation challenge.
%% RFC 9000 Section 9.3.2: Both old and new paths are probed during migration.
-spec check_peer_validation_response(binary(), #state{}) ->
    {new_path_validated, #path_state{}, #state{}}
    | {old_path_validated, #state{}}
    | {address_validated, #state{}}
    | no_match.
check_peer_validation_response(ResponseData, #state{mig = Mig} = State) ->
    Pending = Mig#mig.pending_peer_validation,
    case {answers(ResponseData, Pending), Mig#mig.old_path_validation} of
        {true, _} ->
            case lists:member(ResponseData, Pending#path_state.short_challenges) of
                true ->
                    {address_validated, check_path_mtu(Pending, State)};
                false ->
                    ValidatedPath = Pending#path_state{
                        status = validated, challenge_data = undefined, old_challenges = []
                    },
                    State1 = State#state{mig = Mig#mig{pending_peer_validation = ValidatedPath}},
                    {new_path_validated, ValidatedPath, State1}
            end;
        {_, #path_state{challenge_data = ResponseData} = OldPath} ->
            %% Old path validated - confirms peer is real (anti-spoofing signal)
            ValidatedOldPath = OldPath#path_state{status = validated, challenge_data = undefined},
            {old_path_validated, State#state{
                mig = Mig#mig{old_path_validation = ValidatedOldPath, old_path_probe = undefined}
            }};
        _ ->
            no_match
    end.

%% A probed address answered a challenge that the limit kept under 1200
%% bytes: the address is good, the path gets a full-size challenge
%% (RFC 9000 Section 8.2.1).
check_alt_path_mtu(#path_state{remote_addr = Addr, via = Via} = Path0, Others, State) ->
    Data = crypto:strong_rand_bytes(8),
    Path = Path0#path_state{
        address_validated = true,
        status = validating,
        challenge_data = Data,
        challenge_count = 1,
        short_challenges = []
    },
    State1 = with_alt_path(Path, Others, State),
    send_path_frames(Addr, Via, Path#path_state.dcid, [{path_challenge, Data}], State1).

%% The address answered, but in a datagram too small to show the path
%% carries 1200 bytes; a full-size challenge must be answered before the
%% path is validated (RFC 9000 Sections 8.2.1 and 8.2.3).
check_path_mtu(Pending, #state{mig = Mig} = State) ->
    Data = crypto:strong_rand_bytes(8),
    Path = Pending#path_state{
        address_validated = true,
        challenge_data = Data,
        challenge_count = 1,
        old_challenges = [],
        short_challenges = [],
        deadline = erlang:monotonic_time(millisecond) + path_validation_deadline(State)
    },
    State1 = State#state{mig = Mig#mig{pending_peer_validation = Path}},
    State2 = send_path_challenge_to_addr(
        Path#path_state.remote_addr, Data, Path#path_state.dcid, State1
    ),
    start_path_validation_timer(State2).

%% RFC 9000 Section 8.2.3: a response to any challenge sent on the path.
answers(Data, #path_state{challenge_data = Sent, old_challenges = Old}) ->
    Data =:= Sent orelse lists:member(Data, Old);
answers(_Data, undefined) ->
    false.

%% @doc Decide migration after new path is validated.
%% RFC 9000 Section 9.3.2: Old path validation is an anti-spoofing signal.
%% If both paths validate, accept migration (peer is legitimate).
%% If new path validates but old fails/pending, accept migration (old path might have issues).
-spec decide_migration_after_new_path_validated(#path_state{}, #state{}) -> #state{}.
decide_migration_after_new_path_validated(ValidatedNewPath, State) ->
    %% New path is validated - proceed with migration
    %% Old path validation is informational (anti-spoofing defense)
    #path_state{via = Via, peer_dcid = Used} = ValidatedNewPath,
    case Via =:= current_via(State) orelse answered_under(Used, Via, State) of
        true -> handle_peer_path_validated(ValidatedNewPath, State);
        false -> stay_on_path_in_use(ValidatedNewPath, State)
    end.

%% There is no way back from the preferred address (at_left_address/1). The
%% client is there when it answers from there, under the CID of the packet that
%% told of its move: nobody else can, and a client that stays where it was uses
%% another one there.
answered_under(DCID, Via, #state{current_packet_via = Via, mig = #mig{pass_dcid = DCID}} = State) ->
    not belongs_elsewhere(DCID, Via, State);
answered_under(_DCID, _Via, _State) ->
    false.

%% A validated path to another address of ours than the one in use, with the CID
%% of ours the client answered under if it did so there.
answered_path(#path_state{via = Via} = Path, #state{current_packet_via = From, mig = Mig} = State) ->
    case current_via(State) of
        Via -> Path;
        _ when From =:= Via -> Path#path_state{peer_dcid = Mig#mig.pass_dcid};
        _ -> Path#path_state{peer_dcid = undefined}
    end.

%% The path is good, and is taken once the client sends there.
stay_on_path_in_use(Path, #state{mig = Mig} = State) ->
    Kept = (answered_path(Path, State))#path_state{deadline = undefined},
    InUse = State#state.remote_addr,
    Current = current_via(State),
    case lists:partition(fun(P) -> is_path(InUse, Current, P) end, Mig#mig.alt_paths) of
        {[#path_state{status = validating} = Validating | _], Others} ->
            keep_left_path(Kept, State#state{
                mig = Mig#mig{pending_peer_validation = Validating, alt_paths = Others}
            });
        _ ->
            cancel_timer(Mig#mig.path_validation_timer),
            keep_left_path(Kept, State#state{
                mig = Mig#mig{
                    pending_peer_validation = undefined,
                    old_path_validation = undefined,
                    migration_state = idle,
                    path_validation_timer = undefined,
                    path_validation_token = undefined
                }
            })
    end.

%% @doc Handle successful peer path validation (server accepting client's new address).
%% RFC 9000 Section 9: Complete migration to the validated peer address.
-spec handle_peer_path_validated(#path_state{}, #state{}) -> #state{}.
handle_peer_path_validated(Path, #state{mig = Mig} = State) ->
    %% The peer can have retired the path's CID before it answered. Without
    %% another the path waits for one while its validation lasts
    %% (complete_waiting_path/1): the CID in use is that of another address
    %% (RFC 9000 Section 9.5).
    case with_usable_cid(Path, State) of
        {PendingPath, State1} ->
            move_to_validated_path(PendingPath, State1);
        none ->
            Waiting = Path#path_state{
                status = validated, challenge_data = undefined, old_challenges = []
            },
            State#state{mig = Mig#mig{pending_peer_validation = Waiting}}
    end.

%% The peer gave a CID: a path that had answered already is taken now.
complete_waiting_path(
    #state{mig = #mig{pending_peer_validation = #path_state{status = validated} = Path}} = State
) ->
    handle_peer_path_validated(Path, State);
complete_waiting_path(
    #state{cfg = #conn_cfg{role = client}, mig = #mig{preferred_address = PA}} = State
) when PA =/= undefined ->
    case
        [
            P
         || #path_state{status = validated, remote_addr = Addr} = P <- alt_paths(State),
            is_preferred_address_path(Addr, PA)
        ]
    of
        [Path | _] -> maybe_migrate_to_preferred_address(Path, State);
        [] -> maybe_probe_preferred_address(State)
    end;
complete_waiting_path(State) ->
    State.

move_to_validated_path(PendingPath, #state{mig = #mig{path_validation_timer = Timer}} = State) ->
    cancel_timer(Timer),
    %% RFC 9000 Section 9.5: the path already probed under its own CID, so
    %% that one is promoted here rather than a new one being chosen; the CID
    %% the old path used is then retired.
    UsedDCID = State#state.dcid,
    OldDCID = validated_dcid(State#state.mig, UsedDCID),
    NewDCID = PendingPath#path_state.dcid,
    ValidatedPath = PendingPath#path_state{
        status = validated,
        challenge_data = undefined,
        dcid = NewDCID
    },
    State1 = promote_peer_dcid(
        PendingPath, current_via(State), use_via(PendingPath#path_state.via, State)
    ),
    %% Complete migration to the new peer address
    State2 = drop_probe_of_current(
        retire_left_dcids(
            [OldDCID, UsedDCID],
            [NewDCID],
            complete_migration(ValidatedPath, State1#state{dcid = NewDCID})
        )
    ),
    %% Datagrams held under another CID are not sent to the new path: loss
    %% recovery repeats what they carried.
    Held =
        case UsedDCID of
            NewDCID -> (State2#state.mig)#mig.held;
            _ -> []
        end,
    %% Clear pending validation state including old path validation
    State3 = release_held(State2#state{
        mig = (State2#state.mig)#mig{
            held = Held,
            pending_peer_validation = undefined,
            old_path_validation = undefined,
            old_path_probe = undefined,
            validated_addr = undefined,
            validated_dcid = undefined,
            migration_state = idle,
            path_validation_timer = undefined,
            path_validation_token = undefined
        }
    }),
    %% RFC 9000 Section 9.3: a token for the address just validated. An
    %% active migration reset PMTU to the base size; search again.
    maybe_send_pmtu_probe(maybe_send_new_token(State3)).

promote_peer_dcid(#path_state{via = Via}, Via, State) ->
    State;
promote_peer_dcid(#path_state{peer_dcid = Used}, _Left, #state{mig = Mig} = State) ->
    State#state{mig = Mig#mig{peer_dcid = Used}}.

%% Retire the CIDs of the paths the peer left, unless in use. What was sent to
%% those addresses still counts if the peer comes back (RFC 9000 Section 8).
retire_left_dcids(DCIDs, InUse, #state{mig = Mig} = State) ->
    case lists:usort(DCIDs) -- InUse of
        [] ->
            State;
        Left ->
            Paths = [
                case lists:member(P#path_state.dcid, Left) of
                    true -> count_only(P);
                    false -> P
                end
             || P <- Mig#mig.alt_paths
            ],
            lists:foldl(fun retire_path_cid/2, State#state{mig = Mig#mig{alt_paths = Paths}}, Left)
    end.

%% @doc Auto-migrate to preferred address if the validated path matches.
%% RFC 9000 Section 9.6: Client SHOULD migrate to validated preferred address.
-spec maybe_migrate_to_preferred_address(#path_state{}, #state{}) -> #state{}.
maybe_migrate_to_preferred_address(
    _ValidatedPath, #state{mig = #mig{preferred_address = undefined}} = State
) ->
    State;
maybe_migrate_to_preferred_address(
    #path_state{remote_addr = RemoteAddr} = ValidatedPath,
    #state{mig = #mig{preferred_address = PA}} = State
) ->
    %% Check if validated path matches the preferred address. The path was
    %% probed under its own CID, or under the one that took its place when the
    %% server retired it. With neither the client stays until the server gives
    %% one (complete_waiting_path/1).
    case is_preferred_address_path(RemoteAddr, PA) andalso with_usable_cid(ValidatedPath, State) of
        {#path_state{dcid = CID}, State0} ->
            %% Migrate to preferred address
            State1 = complete_migration(ValidatedPath, State0),
            %% RFC 9000 Section 9.6: MUST use the new CID on the preferred address
            %% Switch CID BEFORE sending any packets (including PMTU probes)
            State2 = retire_replaced_dcid(State1#state.dcid, CID, State1#state{dcid = CID}),
            %% Clear the preferred_address field since migration is complete
            State3 = migration_immediate_ack(
                State2#state{mig = (State2#state.mig)#mig{preferred_address = undefined}}
            ),
            %% Now start PMTU probing on the new path with correct CID
            tell_peer_address(State#state.remote_addr, maybe_send_pmtu_probe(State3));
        _ ->
            State
    end.

%% Check if remote address matches the preferred address
is_preferred_address_path({IPv4, Port}, #preferred_address{ipv4_addr = IPv4, ipv4_port = Port}) when
    IPv4 =/= undefined
->
    true;
is_preferred_address_path({IPv6, Port}, #preferred_address{ipv6_addr = IPv6, ipv6_port = Port}) when
    IPv6 =/= undefined
->
    true;
is_preferred_address_path(_, _) ->
    false.

%% @doc Whether a peer CID is free for a path we have not probed yet.
-spec has_unused_cid(#state{}) -> boolean().
has_unused_cid(#state{cid_pool_state = Pool, dcid = CurrentDCID}) ->
    quic_cid:fresh_dcid(Pool, CurrentDCID) =/= not_found.

%% @doc Move to a new path: take a fresh CID for it, retire the one the old
%% path used, and validate (RFC 9000 Section 9.5).
-spec migrate_to({inet:ip_address(), inet:port_number()}, #state{}) -> #state{}.
%%
%% The other paths were probed from the local address the client leaves, so they
%% end, and their CIDs with them. The preferred address is probed again from the
%% new one (Section 9.6.3).
migrate_to(RemoteAddr, #state{dcid = OldDCID, mig = Mig} = State) ->
    #mig{alt_paths = Paths} = Mig,
    case start_path_probe(RemoteAddr, State#state{mig = Mig#mig{alt_paths = []}}) of
        {ok, State1, NewCID, _Seq} ->
            State2 = lists:foldl(
                fun(Path, S) -> retire_abandoned_path_cid(cancel_probe_timer(Path), S) end,
                retire_path_cid(OldDCID, State1#state{dcid = NewCID}),
                Paths
            ),
            %% The preferred address was not probed from this port yet, unless it is
            %% the one in use.
            Known = maps:filter(
                fun(Addr, _) ->
                    Addr =:= RemoteAddr orelse
                        not is_preferred_address_path(Addr, Mig#mig.preferred_address)
                end,
                State#state.server_addrs
            ),
            maybe_probe_preferred_address(
                migration_immediate_ack(State2#state{server_addrs = Known})
            );
        none ->
            State
    end.

%% draft-ietf-quic-ack-frequency-14 Section 8.4: an IMMEDIATE_ACK alone is a
%% non-probing frame, so the peer moves to the new path and acknowledges at once.
migration_immediate_ack(State) ->
    case peer_takes_ack_frequency(State) of
        true -> send_frame(immediate_ack, State);
        false -> State
    end.

%% Find a path by challenge data
find_path_by_challenge(_Data, []) ->
    not_found;
find_path_by_challenge(Data, [#path_state{challenge_data = Data} = Path | Rest]) ->
    {ok, Path, Rest};
find_path_by_challenge(Data, [Path | Rest]) ->
    case find_path_by_challenge(Data, Rest) of
        {ok, Found, Others} ->
            {ok, Found, [Path | Others]};
        not_found ->
            not_found
    end.

%% @doc Complete migration to a validated path.
%% Updates the current path and conditionally resets state based on migration type.
%% Note: Does NOT start PMTU probing - caller must call maybe_send_pmtu_probe/1
%% after any required CID switches (e.g., for preferred address migration).
-spec complete_migration(#path_state{}, #state{}) -> #state{}.
%% NAT rebinding: preserve CC, loss, and PMTU state (same network path)
%% RFC 9002 Section 9.4: NAT rebinding does not indicate a new path
complete_migration(
    #path_state{status = validated, is_nat_rebinding = true} = NewPath,
    State
) ->
    %% Same network path (only port changed) - keep existing state
    State#state{
        remote_addr = NewPath#path_state.remote_addr,
        current_path = NewPath,
        mig = (State#state.mig)#mig{
            alt_paths = lists:delete(NewPath, (State#state.mig)#mig.alt_paths),
            migration_state = idle,
            pending_peer_validation = undefined
        }
    };
%% Active migration: reset CC, loss, and PMTU (different network path)
%% RFC 9002 Section 9.4: Reset congestion state on path change
complete_migration(
    #path_state{status = validated, is_nat_rebinding = false} = NewPath,
    #state{owner = Owner, current_path = OldPath} = State
) ->
    %% Notify owner of path change (for logging/monitoring), unless it is
    %% behind: a peer can move every round trip.
    OldAddr =
        case OldPath of
            #path_state{remote_addr = A} -> A;
            undefined -> undefined
        end,
    _ = [
        Owner ! {quic, self(), {path_changed, OldAddr, NewPath#path_state.remote_addr}}
     || not owner_behind(State)
    ],
    State1 = reset_path_estimates(State),
    State1#state{
        remote_addr = NewPath#path_state.remote_addr,
        current_path = NewPath,
        mig = (State1#state.mig)#mig{
            alt_paths = lists:delete(NewPath, (State1#state.mig)#mig.alt_paths)
        }
    };
complete_migration(_, State) ->
    %% Can only migrate to validated paths
    State.

%% RFC 9000 Section 9.4: a validated path starts with new estimates, unless
%% only the port of the peer changed.
new_path_estimates(true, State) -> State;
new_path_estimates(false, State) -> reset_path_estimates(State).

%% A new path starts with fresh PMTU, congestion and RTT state.
reset_path_estimates(
    #state{pmtu_state = PMTUState, pmtu_probe_timer = ProbeTimer, pmtu_raise_timer = RaiseTimer} =
        State
) ->
    %% RFC 8899: Reset PMTU on path change
    %% Cancel PMTU timers before resetting state
    cancel_timer(ProbeTimer),
    cancel_timer(RaiseTimer),
    NewPMTUState = quic_pmtu:on_path_change(PMTUState),

    %% RFC 9002 Section 9.4: Reset congestion controller on path change
    %% The new path may have different RTT and bandwidth characteristics.
    %% The loss tracker's sent_q must SURVIVE the switch: replacing it
    %% orphans every in-flight packet (no ACK match, no loss detection,
    %% no PTO since bytes_in_flight reads 0) and their data is never
    %% retransmitted - the peer then stalls on a permanent stream hole.
    NewLossState = quic_loss:reset_for_new_path(State#state.loss_state),
    %% Same algorithm and configured options, starting over.
    #state{cc_state = OldCC, cfg = #conn_cfg{cc_opts = CCOpts}} = State,
    NewCCState = with_flight(quic_cc:new(quic_cc:algorithm(OldCC), CCOpts), NewLossState),

    State#state{
        pmtu_state = NewPMTUState,
        pmtu_probe_timer = undefined,
        pmtu_raise_timer = undefined,
        %% Reset CC and loss detection for new path
        cc_state = NewCCState,
        loss_state = NewLossState,
        pto_dirty = true
    }.

%% @doc Handle NEW_CONNECTION_ID frame from peer.
%% Adds the new CID to our pool of peer CIDs.
%% RFC 9000 Section 5.1.1: Peer must not exceed our active_connection_id_limit.
handle_new_connection_id(_SeqNum, _RetirePrior, _CID, _ResetToken, #state{dcid = <<>>} = State) ->
    %% RFC 9000 Section 19.15
    close_with_transport_error(
        ?QUIC_PROTOCOL_VIOLATION, <<"NEW_CONNECTION_ID with zero-length DCID">>, State
    );
handle_new_connection_id(SeqNum, RetirePrior, CID, ResetToken, State) ->
    case RetirePrior > SeqNum of
        true ->
            %% RFC 9000 §19.15: retire_prior_to MUST NOT exceed sequence_number.
            close_with_transport_error(
                ?QUIC_FRAME_ENCODING_ERROR,
                <<"NEW_CONNECTION_ID retire_prior_to > sequence_number">>,
                State
            );
        false ->
            add_peer_connection_id(SeqNum, RetirePrior, CID, ResetToken, State)
    end.

add_peer_connection_id(SeqNum, RetirePrior, CID, ResetToken, #state{cid_pool_state = Pool} = State) ->
    case quic_cid:add_peer_cid(Pool, SeqNum, RetirePrior, CID, ResetToken) of
        {duplicate, _Pool} ->
            State;
        {error, {reuse, _Seq}} ->
            %% RFC 9000 §19.15: same sequence number, different CID or
            %% reset token.
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION,
                <<"NEW_CONNECTION_ID sequence reuse with different CID">>,
                State
            );
        {error, limit_exceeded} ->
            close_with_transport_error(
                ?QUIC_CONNECTION_ID_LIMIT_ERROR,
                <<"active_connection_id_limit exceeded">>,
                State
            );
        {error, retire_limit_exceeded} ->
            retire_limit_close(State);
        {ok, NewPool, ToRetire} ->
            %% RFC 9000 §5.1.2: if the CID we are sending with is among
            %% the retired ones, switch to an active CID BEFORE retiring.
            %% Keeping a retired DCID makes the peer eventually treat our
            %% packets as unroutable and answer with stateless resets
            %% whose token we discarded with the pruned pool entry - the
            %% connection goes irrecoverably deaf.
            State0 = replace_retired_path_dcids(
                replace_retired_dcid(State#state{cid_pool_state = NewPool})
            ),
            %% The entries go once the peer acknowledges their retirement.
            complete_waiting_path(send_retire_connection_ids(ToRetire, State0))
    end.

%% RFC 9000 Section 5.1.2
retire_limit_close(State) ->
    close_with_transport_error(
        ?QUIC_CONNECTION_ID_LIMIT_ERROR,
        <<"too many unacknowledged RETIRE_CONNECTION_ID">>,
        State
    ).

replace_retired_dcid(#state{cid_pool_state = Pool, dcid = DCID} = State) ->
    case quic_cid:replacement_for_retired_dcid(Pool, DCID) of
        {ok, NewCID} ->
            ?LOG_DEBUG(#{what => dcid_retired_switching, new_cid => NewCID}, ?QUIC_LOG_META),
            %% Datagrams held by the limit on the address are sealed under the
            %% old one, so they are not sent any more. They were not counted
            %% for that limit, and loss recovery repeats what they carried.
            case State#state.mig of
                #mig{migration_state = no_dcid} -> resume_with_cid(NewCID, State);
                Mig -> State#state{dcid = NewCID, mig = Mig#mig{held = []}}
            end;
        keep ->
            State
    end.

%% The paths being validated or probed stop using a CID the peer retired as
%% well (RFC 9000 Section 5.1.2). One that shared the CID in use follows it.
%% Unused ones go to the path being validated, then to the one to go back
%% to, then to probed ones. With none left a path waits for the peer to give
%% more: nothing is sent under a retired CID (send_path_frames/6).
replace_retired_path_dcids(#state{mig = Mig0} = State0) ->
    {Pending, State1} = live_path_dcid(Mig0#mig.pending_peer_validation, State0),
    {Back, State2} = live_path_dcid(path_to_go_back_to(Mig0), State1),
    {Paths, State3} = lists:mapfoldl(fun live_path_dcid/2, State2, Mig0#mig.alt_paths),
    Mig = Mig0#mig{pending_peer_validation = Pending, alt_paths = Paths},
    State3#state{mig = keep_path_to_go_back_to(Back, Mig)}.

path_to_go_back_to(#mig{validated_addr = {_, _} = Addr, validated_dcid = DCID}) ->
    #path_state{remote_addr = Addr, dcid = DCID};
path_to_go_back_to(_Mig) ->
    undefined.

%% The challenge sent there may still be tried again, under the same CID.
keep_path_to_go_back_to(undefined, Mig) ->
    Mig;
keep_path_to_go_back_to(#path_state{remote_addr = Addr, dcid = DCID}, Mig) ->
    Old =
        case Mig#mig.old_path_validation of
            #path_state{remote_addr = Addr} = Path -> Path#path_state{dcid = DCID};
            Other -> Other
        end,
    Mig#mig{validated_dcid = DCID, old_path_validation = Old}.

live_path_dcid(#path_state{status = failed} = Path, State) ->
    {Path, State};
live_path_dcid(
    #path_state{remote_addr = Addr, via = Via, dcid = DCID} = Path,
    #state{cid_pool_state = Pool, dcid = Current} = State
) when DCID =/= undefined ->
    case quic_cid:usable(Pool, DCID) of
        true ->
            {Path, State};
        false ->
            case on_path(Addr, Via, State) of
                true ->
                    {Path#path_state{dcid = Current}, State};
                false ->
                    case quic_cid:bind_replacement(Pool, Addr, Current) of
                        {ok, Pool1, New, Seq} ->
                            {Path#path_state{dcid = New, dcid_seq = Seq}, State#state{
                                cid_pool_state = Pool1
                            }};
                        none ->
                            {Path, State}
                    end
            end
    end;
live_path_dcid(Path, State) ->
    {Path, State}.

%% Drop the peer CIDs whose RETIRE_CONNECTION_ID was acknowledged, late
%% acknowledgements included.
prune_retired_peer_cids(AckedPackets, LateAcked, #state{cid_pool_state = Pool} = State) ->
    case
        [S || #sent_packet{frames = Fs} <- AckedPackets, {retire_connection_id, S} <- Fs] ++
            [S || Fs <- LateAcked, {retire_connection_id, S} <- Fs]
    of
        [] -> State;
        Seqs -> State#state{cid_pool_state = quic_cid:prune_retired_peer(Pool, Seqs)}
    end.

%% RFC 9000 Section 19.16: one RETIRE_CONNECTION_ID per retired sequence.
send_retire_connection_ids(SeqNums, State) ->
    lists:foldl(
        fun(SeqNum, Acc) -> send_frame({retire_connection_id, SeqNum}, Acc) end,
        State,
        lists:sort(SeqNums)
    ).

%% @doc Issue new connection IDs to the peer.
%% RFC 9000 Section 5.1.1: Generates new CIDs with stateless reset tokens.
-spec issue_new_connection_ids(#state{}) -> #state{}.
issue_new_connection_ids(#state{cid_pool_state = Pool} = State) ->
    issue_cids(quic_cid:replenish_needed(Pool), State).

%% Replace retired CIDs (RFC 9000 Section 5.1.1), at most ?CID_REISSUE_BURST
%% per ?CID_REISSUE_INTERVAL_MS. The timer issues what was held back.
replace_retired_cids(#state{cid_pool_state = Pool, cid_reissued = Used} = State) ->
    case quic_cid:replenish_needed(Pool) of
        0 ->
            State;
        Needed ->
            N = min(Needed, max(0, ?CID_REISSUE_BURST - Used)),
            arm_cid_reissue_timer(issue_cids(N, State#state{cid_reissued = Used + N}))
    end.

arm_cid_reissue_timer(#state{cid_reissue_timer = undefined} = State) ->
    State#state{cid_reissue_timer = start_timer(?CID_REISSUE_INTERVAL_MS, cid_reissue)};
arm_cid_reissue_timer(State) ->
    State.

%% Issue N CIDs, then register each with the listener before advertising it,
%% so the peer can use one as a Destination CID the moment the frame lands.
%% Reversed, routing would not recognise it yet.
issue_cids(0, State) ->
    State;
issue_cids(N, #state{cid_pool_state = Pool} = State) when N > 0 ->
    #conn_cfg{stateless_reset_secret = Secret, cid_config = CIDConfig} = State#state.cfg,
    {NewPool, Issued} = quic_cid:issue(Pool, N, Secret, fun() ->
        generate_connection_id(CIDConfig)
    end),
    State1 = State#state{cid_pool_state = NewPool},
    lists:foldl(
        fun({SeqNum, CID, Token}, Acc) ->
            maybe_register_cid(CID, Acc),
            send_frame({new_connection_id, SeqNum, 0, CID, Token}, Acc)
        end,
        State1,
        Issued
    ).

%% How many of the peer's CIDs we will hold, advertised as our
%% active_connection_id_limit.
local_active_limit(#state{cid_pool_state = Pool}) ->
    quic_cid:local_active_limit(Pool).

%% Server connections route through the listener's shared socket, so a
%% newly issued CID must be added to the listener's routing table. Client
%% connections own their socket and route locally, so this is a no-op.
maybe_register_cid(CID, #state{cfg = #conn_cfg{role = server, listener = Listener}}) when
    is_pid(Listener)
->
    quic_listener:register_cid(Listener, CID, self());
maybe_register_cid(_CID, _State) ->
    ok.

maybe_retire_cid(CID, #state{cfg = #conn_cfg{role = server, listener = Listener}}) when
    is_pid(Listener)
->
    quic_listener:retire_cid(Listener, CID);
maybe_retire_cid(_CID, _State) ->
    ok.

%% @doc Compute the next connection-level MAX_DATA limit during receive-window
%% auto-tuning. The limit is anchored at the bytes already received and a window
%% is added on top, with only the *window size* capped at MaxWindow (the largest
%% buffer we are willing to hold). This makes MAX_DATA slide forward as data is
%% consumed — exactly as the per-stream MAX_STREAM_DATA update does.
%%
%% Capping the *absolute* limit at MaxWindow instead (the previous behaviour)
%% froze MAX_DATA once the connection had received MaxWindow bytes in total: the
%% sender then exhausted the connection window and stalled permanently on any
%% transfer larger than MaxWindow, regardless of how fast the receiver consumed.
%% Fast consumption doubles the window; otherwise it grows by one initial window.
-spec next_conn_max_data(
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    boolean()
) -> non_neg_integer().
next_conn_max_data(DataReceived, MaxDataLocal, MaxWindow, _InitialWindow, true) ->
    DataReceived + min(MaxDataLocal * 2, MaxWindow);
next_conn_max_data(DataReceived, MaxDataLocal, MaxWindow, InitialWindow, false) ->
    DataReceived + min(MaxDataLocal + InitialWindow, MaxWindow).

%% @doc Generate a stateless reset token for a connection ID.
%% RFC 9000 §10.3.2 requires the token to be hard for an external
%% observer to guess. When a server-wide secret is configured, derive
%% the token deterministically via HMAC-SHA256 so the same CID always
%% maps to the same token — letting a listener reply with a matching
%% stateless reset for a CID whose per-connection state it no longer
%% holds. Without a secret we fall back to per-CID random bytes.
-spec generate_stateless_reset_token(binary(), #state{}) -> binary().
generate_stateless_reset_token(CID, #state{cfg = #conn_cfg{stateless_reset_secret = Secret}}) ->
    quic_cid:generate_reset_token(CID, Secret).

%% RFC 9000 §8.1.3 server-side issuance. A NEW_TOKEN frame binds the
%% client's current source address to an encrypted envelope so the
%% client can skip the retry round-trip on a future connection.
%% Requires a token secret; reuses the same listener-wide secret as
%% stateless reset to avoid spawning a second knob. Only emitted on
%% server-role connections that reached the connected state, and not
%% while the client's current address is still being validated.
maybe_send_new_token(#state{cfg = #conn_cfg{role = client}} = State) ->
    State;
maybe_send_new_token(#state{cfg = #conn_cfg{stateless_reset_secret = undefined}} = State) ->
    State;
maybe_send_new_token(#state{mig = #mig{migration_state = validating_peer}} = State) ->
    State;
maybe_send_new_token(
    #state{
        remote_addr = Addr,
        cfg = #conn_cfg{
            role = server,
            stateless_reset_secret = Secret
        }
    } = State
) ->
    Token = quic_address_token:encode_new_token(
        Secret, Addr, erlang:system_time(millisecond)
    ),
    send_frame({new_token, Token}, State).

%% RFC 9000 §8.1: validate the Token field a client placed in its
%% Initial. Returns a `validated | {error, Reason} | no_token'
%% judgement. Clients and tokenless Initials skip; for servers with
%% a token secret the seal + address + freshness (+ ODCID on retry
%% tokens) are all checked. This is currently advisory — the listener
%% doesn't yet retry, so validation outcomes only surface in logs.
maybe_validate_initial_token(<<>>, _State) ->
    no_token;
maybe_validate_initial_token(_Token, #state{cfg = #conn_cfg{role = client}}) ->
    no_token;
maybe_validate_initial_token(_Token, #state{hs = #hs{address_validated = true}}) ->
    %% Listener already ran the full token check. Skipping here avoids
    %% duplicating the HMAC verify on the hot path.
    validated;
maybe_validate_initial_token(_Token, #state{cfg = #conn_cfg{stateless_reset_secret = undefined}}) ->
    no_token;
maybe_validate_initial_token(Token, #state{
    remote_addr = Addr,
    cfg = #conn_cfg{
        stateless_reset_secret = Secret
    }
}) ->
    case quic_address_token:decode(Secret, Token) of
        {ok, Decoded} ->
            case quic_address_token:matches_addr(Decoded, Addr) of
                true -> validate_token_age(Decoded);
                false -> {error, address_mismatch, Decoded}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

validate_token_age(Decoded) ->
    case quic_address_token:validate(Decoded, #{}) of
        ok -> validated;
        {error, Reason} -> {error, Reason}
    end.

%% @doc Validate connection ID parameters from peer transport params.
%% RFC 9000 Section 7.3: Endpoints MUST validate connection ID parameters.
%% - initial_source_connection_id must match SCID in Initial packet
%% - original_destination_connection_id (server only) must match original DCID
%% - retry_source_connection_id (if Retry used) must match Retry packet SCID
-spec validate_connection_id_params(map(), #state{}) -> ok | {error, term()}.
validate_connection_id_params(TransportParams, #state{cfg = #conn_cfg{role = client}} = State) ->
    %% Client validates server's transport params
    #state{
        dcid = CurrentDCID,
        cfg = #conn_cfg{
            original_dcid = OriginalDCID
        },
        hs = #hs{
            retry_received = RetryReceived,
            retry_scid = RetrySCID
        }
    } = State,

    %% Server must include original_destination_connection_id matching our original DCID
    case maps:get(original_dcid, TransportParams, undefined) of
        undefined ->
            {error, missing_original_dcid};
        OriginalDCID ->
            %% Matches - continue validation
            validate_initial_scid(TransportParams, CurrentDCID, RetryReceived, RetrySCID);
        Other ->
            {error, {original_dcid_mismatch, expected, OriginalDCID, got, Other}}
    end;
validate_connection_id_params(TransportParams, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% Server validates client's transport params
    #state{dcid = ClientSCID} = State,

    %% Client must include initial_source_connection_id matching their SCID
    case maps:get(initial_scid, TransportParams, undefined) of
        undefined ->
            {error, missing_initial_scid};
        ClientSCID ->
            ok;
        Other ->
            {error, {initial_scid_mismatch, expected, ClientSCID, got, Other}}
    end.

%% Helper to validate initial_scid and retry_scid for client
validate_initial_scid(TransportParams, CurrentDCID, RetryReceived, RetrySCID) ->
    %% Server's initial_source_connection_id must match current DCID
    case maps:get(initial_scid, TransportParams, undefined) of
        undefined ->
            {error, missing_initial_scid};
        CurrentDCID ->
            %% Matches - check retry_scid if Retry was used
            validate_retry_scid(TransportParams, RetryReceived, RetrySCID);
        Other ->
            {error, {initial_scid_mismatch, expected, CurrentDCID, got, Other}}
    end.

validate_retry_scid(TransportParams, false, _RetrySCID) ->
    %% No Retry received - server MUST NOT include retry_source_connection_id
    case maps:is_key(retry_scid, TransportParams) of
        true -> {error, retry_scid_without_retry};
        false -> ok
    end;
validate_retry_scid(TransportParams, true, RetrySCID) ->
    %% Retry was received - server MUST include matching retry_source_connection_id
    case maps:get(retry_scid, TransportParams, undefined) of
        undefined ->
            {error, missing_retry_scid_after_retry};
        RetrySCID ->
            ok;
        Other ->
            {error, {retry_scid_mismatch, expected, RetrySCID, got, Other}}
    end.

%% @doc Apply peer transport parameters to connection state.
%% Extracts flow control limits, stream limits, and CID limit from peer's transport params.
%% RFC 9000 Section 7.4: Transport parameters are applied after the handshake completes.
%% RFC 9000 Section 7.3: Validates connection ID parameters before applying.
apply_peer_transport_params(missing, State) ->
    %% RFC 9001 Section 8.2: error 0x016d, a TLS missing_extension alert
    State#state{
        close_reason =
            {pending_close, transport, ?QUIC_CRYPTO_ERROR_BASE + ?TLS_ALERT_MISSING_EXTENSION,
                <<"missing quic_transport_parameters">>}
    };
apply_peer_transport_params({error, Reason}, State) ->
    State#state{
        close_reason =
            {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, tp_reason_to_binary(Reason)}
    };
apply_peer_transport_params(TransportParams, State) ->
    case validate_peer_transport_params(TransportParams, State) of
        ok ->
            %% A 0-RTT open refused under the remembered limits can succeed
            %% under the ones the peer sends now.
            State1 = apply_peer_transport_params_internal(TransportParams, State),
            maybe_notify_streams_available(uni, maybe_notify_streams_available(bidi, State1));
        {error, Reason} ->
            ?LOG_DEBUG(
                #{what => transport_parameter_validation_failed, reason => Reason},
                ?QUIC_LOG_META
            ),
            ReasonBin = tp_reason_to_binary(Reason),
            Code = tp_error_code(Reason),
            %% Mark the violation. `maybe_emit_pending_close/1' picks this up
            %% after the server flight so the peer has handshake keys to
            %% decrypt the CLOSE. The `{pending_close, ...}' tag is distinct
            %% from `{transport, ...}' so check_state_transition does not
            %% move us to draining before the flight is sent.
            State#state{close_reason = {pending_close, transport, Code, ReasonBin}}
    end.

tp_error_code({version_negotiation_error, _}) -> ?QUIC_VERSION_NEGOTIATION_ERROR;
tp_error_code(_) -> ?QUIC_TRANSPORT_PARAMETER_ERROR.

%% The peer's transport parameters from a parsed ClientHello or
%% EncryptedExtensions, or why there are none.
peer_transport_params(Info) ->
    case maps:get(transport_params_status, Info, ok) of
        ok -> maps:get(transport_params, Info, #{});
        Failed -> Failed
    end.

%% Run all peer-transport-parameter validation checks: connection-id params,
%% role-specific disallowed-parameter rejection, and range checks on
%% numeric parameters per RFC 9000 Section 18.2.
validate_peer_transport_params(TransportParams, State) ->
    case validate_connection_id_params(TransportParams, State) of
        ok ->
            case validate_role_specific_params(TransportParams, State) of
                ok -> quic_tls:validate_transport_param_constraints(TransportParams);
                Error -> Error
            end;
        Error ->
            Error
    end.

validate_role_specific_params(TransportParams, #state{cfg = #conn_cfg{role = server}} = State) ->
    %% Per RFC 9000 Section 18.2, these parameters MUST NOT be sent by a client.
    ServerOnly = [
        original_dcid,
        preferred_address,
        retry_scid,
        stateless_reset_token
    ],
    case [K || K <- ServerOnly, maps:is_key(K, TransportParams)] of
        [] -> validate_version_information(TransportParams, State);
        [Forbidden | _] -> {error, {forbidden_client_param, Forbidden}}
    end;
validate_role_specific_params(TransportParams, #state{cfg = #conn_cfg{role = client}} = State) ->
    validate_version_information(TransportParams, State).

%% RFC 9368 Section 4: the peer's Chosen Version must be the version in use.
validate_version_information(TP, #state{cfg = #conn_cfg{role = server}} = State) ->
    case maps:get(version_information, TP, undefined) of
        undefined ->
            ok;
        {Chosen, Available} ->
            case {lists:member(Chosen, Available), (Chosen =:= first_flight_version(State))} of
                {false, _} -> {error, {transport_parameter_error, version_information}};
                {true, false} -> {error, {version_negotiation_error, Chosen}};
                {true, true} -> ok
            end
    end;
validate_version_information(TP, #state{cfg = #conn_cfg{supported_versions = Ours}} = State) ->
    case maps:get(version_information, TP, undefined) of
        undefined ->
            ok;
        {Chosen, _Available} ->
            case lists:member(Chosen, Ours) andalso (Chosen =:= State#state.version) of
                true -> ok;
                false -> {error, {version_negotiation_error, Chosen}}
            end
    end.

%% The version of the client's first flight, from before any compatible switch.
first_flight_version(#state{hs = #hs{initial_keys_alt = {V, _}}}) -> V;
first_flight_version(#state{version = V}) -> V.

tp_reason_to_binary(Reason) ->
    list_to_binary(io_lib:format("~p", [Reason])).

%% After the server flight is sent, emit a pending CONNECTION_CLOSE at
%% handshake level so the peer can decrypt it (peer has just derived
%% handshake keys from ServerHello). Flips the close_reason to the final
%% {Class, Code, Reason} tuple so check_state_transition moves to draining.
maybe_emit_pending_close(#state{close_reason = {pending_close, Class, Code, Reason}} = State) ->
    close_with_error(handshake, Class, Code, 0, Reason, State);
maybe_emit_pending_close(State) ->
    State.

%% Internal function to apply transport params after CID validation passes
apply_peer_transport_params_internal(TransportParams, State) ->
    %% Extract connection-level flow control: how much WE can send to THEM
    %% Peer's initial_max_data tells us the max bytes we can send on this connection
    %% RFC 9000 Section 18.2: an absent parameter is 0
    MaxDataRemote = maps:get(initial_max_data, TransportParams, 0),

    %% Extract stream-level flow control limits for streams we send on
    %% initial_max_stream_data_bidi_remote: limit for streams WE initiate (from peer's perspective, we're "remote")
    %% initial_max_stream_data_bidi_local: limit for streams THEY initiate (from peer's perspective, they're "local")
    %% initial_max_stream_data_uni: limit for unidirectional streams we initiate
    MaxStreamDataBidiRemote = maps:get(
        initial_max_stream_data_bidi_remote,
        TransportParams,
        0
    ),
    MaxStreamDataBidiLocal = maps:get(
        initial_max_stream_data_bidi_local,
        TransportParams,
        0
    ),
    MaxStreamDataUni = maps:get(
        initial_max_stream_data_uni,
        TransportParams,
        0
    ),

    ?LOG_DEBUG(
        #{
            what => apply_peer_transport_params,
            max_data_remote => MaxDataRemote,
            max_stream_data_bidi_remote => MaxStreamDataBidiRemote,
            max_stream_data_bidi_local => MaxStreamDataBidiLocal,
            max_stream_data_uni => MaxStreamDataUni,
            raw_params => TransportParams
        },
        ?QUIC_LOG_META
    ),

    %% Extract stream limits: how many streams WE can open
    MaxStreamsBidi = maps:get(initial_max_streams_bidi, TransportParams, 0),
    MaxStreamsUni = maps:get(initial_max_streams_uni, TransportParams, 0),

    %% Extract max_datagram_frame_size (RFC 9221): peer's max datagram size
    %% Default is 0 (datagrams not supported)
    MaxDatagramFrameSize = maps:get(max_datagram_frame_size, TransportParams, 0),

    %% Extract disable_active_migration (RFC 9000 Section 18.2)
    %% If true, peer has indicated they don't want to receive traffic from different addresses
    PeerDisableMigration = maps:get(disable_active_migration, TransportParams, false),

    %% RFC 9000 §10.3: the peer's stateless_reset_token applies to its
    %% sequence-0 CID. Record it so a later stateless reset is recognised by
    %% check_stateless_reset/2 (only servers send this, so only clients store it).
    NewCIDPool = apply_peer_cid_params(TransportParams, State),

    %% Store stream data limits in state for use when opening streams
    %% These tell us how much we can send on different stream types
    State#state{
        transport_params = maps:merge(TransportParams, #{
            %% Store parsed limits for easy access
            peer_max_stream_data_bidi_remote => MaxStreamDataBidiRemote,
            peer_max_stream_data_bidi_local => MaxStreamDataBidiLocal,
            peer_max_stream_data_uni => MaxStreamDataUni
        }),
        cid_pool_state = NewCIDPool,
        loss_state = peer_ack_params(TransportParams, State#state.loss_state),
        %% Connection-level send limit
        max_data_remote = MaxDataRemote,
        %% Stream limits (how many streams we can open)
        max_streams_bidi_remote = MaxStreamsBidi,
        max_streams_uni_remote = MaxStreamsUni,
        %% Datagram size limit (RFC 9221)
        max_datagram_frame_size_remote = MaxDatagramFrameSize,
        mig = (State#state.mig)#mig{
            %% Migration disabled by peer (RFC 9000 Section 18.2)
            peer_disable_migration = PeerDisableMigration
        }
    }.

%% The peer's ACK timing, which loss detection needs to read its ACK Delay
%% field and to size the PTO (RFC 9002 Sections 5.3 and 6.2.1).
peer_ack_params(_TransportParams, undefined) ->
    undefined;
peer_ack_params(TransportParams, LossState) ->
    quic_loss:set_peer_ack_params(
        LossState,
        maps:get(ack_delay_exponent, TransportParams, ?DEFAULT_ACK_DELAY_EXPONENT),
        maps:get(max_ack_delay, TransportParams, ?DEFAULT_MAX_ACK_DELAY)
    ).

%% Record the peer's transport-parameter stateless_reset_token (RFC 9000 §10.3)
%% against our current DCID (the peer's initial source CID), as a sequence-0
%% entry in the peer CID pool. This is what lets check_stateless_reset/2 match a
%% reset for the initial connection ID — a steady connection never receives a
%% NEW_CONNECTION_ID frame, so without this the token is never stored.
apply_peer_cid_params(TransportParams, #state{cid_pool_state = Pool}) ->
    %% Sequence 0 already exists, installed when the peer's Initial was
    %% adopted; the token only fills it in.
    Token = maps:get(stateless_reset_token, TransportParams, undefined),
    Limit = maps:get(active_connection_id_limit, TransportParams, 2),
    quic_cid:set_peer_active_limit(
        quic_cid:record_initial_reset_token(Pool, Token), Limit
    ).

%% @doc Handle RETIRE_CONNECTION_ID frame from peer.
%% Marks the specified CID in our local pool as retired.
handle_retire_connection_id(SeqNum, #state{cid_pool_state = Pool} = State) ->
    case quic_cid:retire_local(Pool, SeqNum) of
        {error, unissued} ->
            %% RFC 9000 §19.16: retiring a sequence number we never issued.
            close_with_transport_error(
                ?QUIC_PROTOCOL_VIOLATION,
                <<"RETIRE_CONNECTION_ID for unissued sequence number">>,
                State
            );
        {ok, NewPool, RetiredCID} ->
            %% Drop the retired CID from the listener routing table so it
            %% no longer maps to this connection.
            _ =
                case RetiredCID of
                    undefined -> ok;
                    _ -> maybe_retire_cid(RetiredCID, State)
                end,
            #state{mig = #mig{homes = Homes} = Mig} = State,
            replace_retired_cids(State#state{
                cid_pool_state = NewPool, mig = Mig#mig{homes = maps:remove(RetiredCID, Homes)}
            })
    end.

%%====================================================================
%% PMTU Discovery (RFC 8899)
%%====================================================================

%% @doc Initialize PMTU probing after handshake completes.
%% Uses peer's max_udp_payload_size from transport parameters.
-spec init_pmtu_probing(map(), #state{}) -> #state{}.
init_pmtu_probing(TransportParams, #state{pmtu_state = PMTUState} = State) ->
    PeerMaxUdp = maps:get(max_udp_payload_size, TransportParams, undefined),
    NewPMTUState = quic_pmtu:on_connection_established(PeerMaxUdp, PMTUState),
    State1 = State#state{pmtu_state = NewPMTUState},
    %% Start probing if enabled and should probe
    maybe_send_pmtu_probe(State1).

%% @doc Send a PMTU probe packet if conditions are met.
-spec maybe_send_pmtu_probe(#state{}) -> #state{}.
maybe_send_pmtu_probe(#state{pmtu_state = undefined} = State) ->
    State;
maybe_send_pmtu_probe(#state{pmtu_state = PMTUState} = State) ->
    case quic_pmtu:should_probe(PMTUState) of
        true ->
            send_pmtu_probe(State);
        false ->
            %% Check if search is complete and set raise timer
            case quic_pmtu:get_state(PMTUState) of
                search_complete ->
                    maybe_set_pmtu_raise_timer(State);
                _ ->
                    State
            end
    end.

%% @doc Send a PMTU probe packet.
-spec send_pmtu_probe(#state{}) -> #state{}.
send_pmtu_probe(#state{pmtu_state = PMTUState} = State) ->
    %% Calculate header size (approximate)
    HeaderSize = 50,
    case quic_pmtu:create_probe_packet(PMTUState, HeaderSize) of
        {_ProbeSize, []} -> State;
        {ProbeSize, Frames} -> send_pmtu_probe_packet(ProbeSize, Frames, State)
    end.

%% @doc Send the PMTU probe packet: PING and PADDING, with IMMEDIATE_ACK
%% when the peer takes it so the probe's ACK beats the probe timer
%% (draft-ietf-quic-ack-frequency-14 Section 8.3).
%% A probe is ack-eliciting and in flight, so it waits for the congestion
%% window like any packet (RFC 9000 Section 14.4, RFC 9002 Section 2); one
%% the window refuses is tried again when the probe timer fires. Its loss
%% is decided by quic_pmtu and is no congestion signal (cc_after_loss/6).
-spec send_pmtu_probe_packet(pos_integer(), list(), #state{}) -> #state{}.
send_pmtu_probe_packet(_ProbeSize, _Frames, #state{app_keys = undefined} = State) ->
    %% No keys available yet
    State;
send_pmtu_probe_packet(ProbeSize, Frames, State0) ->
    case app_admit(ProbeSize, [ping], State0) of
        {blocked, State} ->
            set_pmtu_probe_timer(State);
        {ok, #state{pmtu_state = PMTUState, pn_app = PNSpace} = State, CCState} ->
            PN = PNSpace#pn_space.next_pn,
            {_Gen, NewPMTUState} = quic_pmtu:on_probe_sent(PN, PMTUState),
            {Payload, Tracked} = pmtu_probe_payload(ProbeSize, Frames, PN, State),
            set_pmtu_probe_timer(
                send_app_packet_internal(
                    Payload, Tracked, State#state{pmtu_state = NewPMTUState}, CCState
                )
            )
    end.

%% The probe payload, padded to ProbeSize on the wire, and the frames it
%% is tracked with.
pmtu_probe_payload(ProbeSize, Frames, PN, #state{dcid = DCID} = State) ->
    Immediate = pmtu_immediate_ack(State),
    EncodedFrames = <<Immediate/binary, (encode_pmtu_frames(Frames))/binary>>,
    %% Account for: header (1 + DCID), PN (1-4), auth tag (16)
    HeaderLen = 1 + byte_size(DCID),
    CurrentSize = HeaderLen + send_pn_length(app, PN, State) + byte_size(EncodedFrames) + 16,
    ExtraPadding = max(0, ProbeSize - CurrentSize),
    Tracked =
        case Immediate of
            <<>> -> [ping, padding];
            _ -> [immediate_ack, ping, padding]
        end,
    {<<EncodedFrames/binary, (binary:copy(<<0>>, ExtraPadding))/binary>>, Tracked}.

pmtu_immediate_ack(State) ->
    case peer_takes_ack_frequency(State) of
        true -> quic_frame:encode(immediate_ack);
        false -> <<>>
    end.

%% @doc Encode PMTU probe frames (PING + PADDING).
-spec encode_pmtu_frames([term()]) -> binary().
encode_pmtu_frames(Frames) ->
    lists:foldl(
        fun
            (ping, Acc) ->
                <<Acc/binary, ?FRAME_PING>>;
            ({padding, N}, Acc) ->
                Padding = binary:copy(<<0>>, N),
                <<Acc/binary, Padding/binary>>
        end,
        <<>>,
        Frames
    ).

%% @doc Set the PMTU probe timeout timer.
%% Uses 5x smoothed RTT as probe timeout (quic-go pattern).
%% This is more responsive than 5x PTO and follows quic-go's approach.
%% Uses unique reference in message to detect stale timer events
-spec set_pmtu_probe_timer(#state{}) -> #state{}.
set_pmtu_probe_timer(#state{pmtu_probe_timer = OldTimer, loss_state = LossState} = State) ->
    cancel_timer(OldTimer),
    %% Use 5x smoothed RTT as probe timeout (quic-go pattern)
    %% With reasonable minimum for very low RTT networks
    Timeout =
        case LossState of
            undefined ->
                ?PMTU_DEFAULT_PROBE_TIMEOUT;
            _ ->
                SRTT = quic_rtt:smoothed(quic_loss:rtt(LossState)),
                max(1000, 5 * SRTT)
        end,
    Ref = erlang:start_timer(Timeout, self(), pmtu_probe_timeout),
    State#state{pmtu_probe_timer = Ref}.

%% @doc Set the PMTU raise timer for periodic re-probing.
%% Uses unique reference in message to detect stale timer events
-spec maybe_set_pmtu_raise_timer(#state{}) -> #state{}.
maybe_set_pmtu_raise_timer(#state{pmtu_raise_timer = undefined} = State) ->
    Ref = erlang:start_timer(
        (State#state.cfg)#conn_cfg.pmtu_raise_interval, self(), pmtu_raise_timeout
    ),
    State#state{pmtu_raise_timer = Ref};
maybe_set_pmtu_raise_timer(State) ->
    State.

%% Whether a PMTU probe packet is in flight awaiting ACK/loss.
-spec pmtu_probe_outstanding(#state{}) -> boolean().
pmtu_probe_outstanding(#state{pmtu_state = undefined}) ->
    false;
pmtu_probe_outstanding(#state{pmtu_state = #pmtu_state{probe_pn = ProbePN}}) ->
    ProbePN =/= undefined.

%% @doc Handle ACK of a potential PMTU probe packet.
-spec handle_pmtu_probe_ack(non_neg_integer(), #state{}) -> #state{}.
handle_pmtu_probe_ack(_PacketNumber, #state{pmtu_state = undefined} = State) ->
    State;
handle_pmtu_probe_ack(PacketNumber, #state{pmtu_state = PMTUState, cc_state = CCState} = State) ->
    case quic_pmtu:get_state(PMTUState) of
        searching ->
            %% Check if this ACK is for our probe packet
            case PMTUState#pmtu_state.probe_pn of
                PacketNumber ->
                    %% This is our probe - process it with generation check
                    Gen = quic_pmtu:get_generation(PMTUState),
                    OldMTU = quic_pmtu:current_mtu(PMTUState),
                    NewPMTUState = quic_pmtu:on_probe_acked(PacketNumber, Gen, PMTUState),
                    NewMTU = quic_pmtu:current_mtu(NewPMTUState),

                    %% Update congestion control if MTU changed
                    NewCCState =
                        case NewMTU > OldMTU of
                            true -> quic_cc:update_mtu(CCState, NewMTU);
                            false -> CCState
                        end,

                    %% Cancel probe timer and continue probing
                    cancel_timer(State#state.pmtu_probe_timer),
                    State1 = State#state{
                        pmtu_state = NewPMTUState,
                        cc_state = NewCCState,
                        pmtu_probe_timer = undefined
                    },
                    maybe_send_pmtu_probe(State1);
                _ ->
                    %% ACK for non-probe packet - ignore for PMTU
                    State
            end;
        _ ->
            %% Not searching, just reset black hole counter on any ACK
            NewPMTUState = quic_pmtu:on_packet_acked(PMTUState),
            State#state{pmtu_state = NewPMTUState}
    end.

%% @doc Handle loss of a potential PMTU probe packet.
%% PacketSize is passed directly since lost packets are removed from sent_packets
%% before this function is called.
-spec handle_pmtu_probe_loss(non_neg_integer(), non_neg_integer(), #state{}) -> #state{}.
handle_pmtu_probe_loss(_PacketNumber, _PacketSize, #state{pmtu_state = undefined} = State) ->
    State;
handle_pmtu_probe_loss(PacketNumber, _PacketSize, #state{pmtu_state = PMTUState} = State) ->
    case quic_pmtu:get_state(PMTUState) of
        searching ->
            %% Check if this loss is for our probe packet
            case PMTUState#pmtu_state.probe_pn of
                PacketNumber ->
                    Gen = quic_pmtu:get_generation(PMTUState),
                    NewPMTUState = quic_pmtu:on_probe_lost(PacketNumber, Gen, PMTUState),
                    State1 = State#state{pmtu_state = NewPMTUState},
                    maybe_send_pmtu_probe(State1);
                _ ->
                    %% Loss of non-probe packet - ignore for PMTU
                    State
            end;
        _ ->
            %% Black hole detection is handled per event, see
            %% handle_pmtu_loss_event/2.
            State
    end.

%% @doc Black hole detection, ack side: a large packet acknowledged in
%% this ACK proves the path still passes them.
-spec handle_pmtu_ack_event([#sent_packet{}], #state{}) -> #state{}.
handle_pmtu_ack_event(_Acked, #state{pmtu_state = undefined} = State) ->
    State;
handle_pmtu_ack_event([], State) ->
    State;
handle_pmtu_ack_event(Acked, #state{pmtu_state = PMTUState} = State) ->
    case quic_pmtu:has_black_hole_strikes(PMTUState) of
        true ->
            State#state{pmtu_state = quic_pmtu:on_ack_event(current_path_sizes(Acked), PMTUState)};
        false ->
            State
    end.

%% @doc Black hole detection, loss side: the newly declared losses of one
%% ACK are one strike if any of them was a large packet. Drops the MTU
%% to base when the strikes reach the threshold.
-spec handle_pmtu_loss_event([#sent_packet{}], #state{}) -> #state{}.
handle_pmtu_loss_event(_Lost, #state{pmtu_state = undefined} = State) ->
    State;
handle_pmtu_loss_event([], State) ->
    State;
handle_pmtu_loss_event(Lost, #state{pmtu_state = PMTUState, cc_state = CCState} = State) ->
    case quic_pmtu:get_state(PMTUState) of
        search_complete ->
            OldMTU = quic_pmtu:current_mtu(PMTUState),
            NewPMTUState = quic_pmtu:on_loss_event(current_path_sizes(Lost), PMTUState),
            NewMTU = quic_pmtu:current_mtu(NewPMTUState),
            NewCCState =
                case NewMTU < OldMTU of
                    true -> quic_cc:update_mtu(CCState, NewMTU);
                    false -> CCState
                end,
            State#state{
                pmtu_state = NewPMTUState,
                cc_state = NewCCState
            };
        _ ->
            State
    end.

%% The challenge to an old path says nothing about the current one.
current_path_sizes(Packets) ->
    [
        Size
     || #sent_packet{size = Size, frames = Frames} <- Packets,
        not lists:keymember(path_challenge, 1, Frames)
    ].

%% @doc Get the current MTU for sending.
-spec get_current_mtu(#state{}) -> pos_integer().
get_current_mtu(#state{pmtu_state = undefined}) ->
    ?DEFAULT_MAX_UDP_PAYLOAD_SIZE;
get_current_mtu(#state{pmtu_state = PMTUState}) ->
    quic_pmtu:current_mtu(PMTUState).

%% The `max_udp_payload_size' transport parameter (RFC 9000 §18.2): the
%% largest UDP payload we are willing to receive. Distinct from the PMTU
%% ceiling, which bounds what we send. Defaults to what a 1500-byte path
%% delivers for the local address family, since a peer that takes the
%% parameter at face value and sends more would have it dropped.
-spec advertised_max_udp_payload_size(#state{}) -> pos_integer().
advertised_max_udp_payload_size(#state{cfg = #conn_cfg{max_udp_payload_size_local = Size}}) when
    is_integer(Size)
->
    Size;
advertised_max_udp_payload_size(#state{remote_addr = {IP, _Port}}) when is_tuple(IP) ->
    default_max_udp_payload_size(address_family(IP));
advertised_max_udp_payload_size(_State) ->
    default_max_udp_payload_size(inet6).

%% 1500-byte IP MTU less the IP and UDP headers.
default_max_udp_payload_size(inet) -> 1500 - 20 - 8;
default_max_udp_payload_size(inet6) -> 1500 - 40 - 8.
