%%% -*- erlang -*-
%%%
%%% HTTP/3 connection state machine (RFC 9114)
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @doc HTTP/3 connection management.
%%%
%%% This module implements the HTTP/3 connection layer on top of QUIC.
%%% It manages critical unidirectional streams (control, QPACK encoder/decoder),
%%% request/response streams, and the HTTP/3 protocol state machine.
%%% @end

-module(quic_h3_connection).

-behaviour(gen_statem).

%% API
-export([
    start_link/3,
    start_link/4,
    prime/1,
    take_over/2,
    request/2,
    request/3,
    open_bidi_stream/2,
    open_bidi_stream/3,
    open_uni_stream/2,
    send_response/4,
    respond/5,
    send_data/3,
    send_data/4,
    send_trailers/3,
    cancel_stream/2,
    cancel_stream/3,
    goaway/1,
    close/1,
    close/2,
    get_settings/1,
    get_peer_settings/1,
    get_quic_conn/1,
    %% Server Push API (RFC 9114 Section 4.6)
    push/3,
    send_push_response/4,
    send_push_data/4,
    %% Client Push API
    set_max_push_id/2,
    cancel_push/2,
    %% Per-stream handler registration
    set_stream_handler/3,
    set_stream_handler/4,
    unset_stream_handler/2,
    consume/3,
    %% HTTP Datagrams (RFC 9297)
    send_datagram/3,
    h3_datagrams_enabled/1,
    max_datagram_size/2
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
    bootstrapping/3,
    awaiting_quic/3,
    early_data/3,
    h3_connecting/3,
    connected/3,
    goaway_sent/3,
    goaway_received/3,
    closing/3
]).

-include("quic.hrl").
-include("quic_h3.hrl").

%% Per-stream calls every state answers, so a caller never waits on a
%% state that has no clause for them.
-define(STREAM_CALL(C),
    (is_tuple(C) andalso
        (element(1, C) =:= set_stream_handler orelse
            element(1, C) =:= unset_stream_handler orelse
            element(1, C) =:= consume))
).

%% defer_requests_until_settings is on and the peer's SETTINGS are not in.
-define(HOLDING_STREAMS(S),
    (S#state.defer_requests andalso not S#state.settings_received)
).

%% The owner is given the body of a stream no handler registered for.
-define(OWNER_READS(S),
    (S#state.role =:= client orelse S#state.owner_reads)
).

%% How many streams and pushes ended by a HEAD, 204 or 304 response are remembered.
-define(NO_CONTENT_ENDED_MAX, 128).

%% Ended claims kept before QUIC is asked which streams are gone.
-define(SWEEP_CLAIMS_MIN, 128).

%% QUIC's events about a stream, which keep their order when they wait.
-define(IS_STREAM_EVENT(E),
    (is_tuple(E) andalso
        (element(1, E) =:= stream_opened orelse
            element(1, E) =:= stream_data orelse
            element(1, E) =:= stream_reset orelse
            element(1, E) =:= stop_sending))
).

%% The peer opened this stream: client-initiated ids are even.
-define(IS_PEER_STREAM(Id, S), ((S#state.role =:= server) =:= ((Id) band 1 =:= 0))).

-define(IS_PRIORITY_UPDATE(T),
    ((T) =:= ?H3_FRAME_PRIORITY_UPDATE_REQUEST orelse (T) =:= ?H3_FRAME_PRIORITY_UPDATE_PUSH)
).

%% Test exports - only available when compiled with TEST defined
-ifdef(TEST).
-export([
    state_record_size/0,
    handle_stream_data/4,
    handle_stream_closed/2,
    handle_stream_closed/3,
    handle_control_frame/2,
    handle_request_frame/5,
    is_critical_stream/2,
    partition_blocked_streams/2,
    validate_trailer_headers/2,
    validate_request_headers/2,
    calculate_field_section_size/1,
    validate_outbound_headers/2,
    validate_outbound_request_headers/2,
    cleanup_blocked_streams_on_goaway/2,
    process_push_stream_id/5,
    update_stream_with_headers/4,
    allocate_push_id/1,
    validate_push_response_headers/1,
    cleanup_push_stream/3,
    validate_push_promise_duplicate/3,
    goaway_id_to_send/1,
    validate_promised_request_headers/2,
    handle_push_frame/5,
    handle_priority_update_frame/2,
    handle_priority_update_push_frame/2,
    do_cancel_stream/3,
    do_send_trailers/3,
    do_respond/5,
    pre_claim_bidi_stream/3,
    assign_uni_stream/3,
    validate_peer_h3_datagram_with/1,
    deliver_h3_datagram/2,
    decode_h3_datagram/1,
    handle_peer_reset/4,
    maybe_close_if_drained/1
]).
-endif.

%% Exposed for tests and introspection; not part of the public H3 API.
-export([
    test_deferred_requests/1,
    test_discarded_uni_streams/1,
    test_stream/2,
    test_push_stream/2,
    test_stream_buffers/1,
    test_stream_data_buffers/1,
    test_stream_handlers/1,
    test_streams/1,
    test_unread_streams/1,
    test_claimed_streams/1,
    test_bidi_type_buffers/1,
    test_blocked_streams/1,
    test_pending_response_headers/1
]).

%%====================================================================
%% Types
%%====================================================================

-type role() :: client | server.
-type stream_id() :: non_neg_integer().
-type error_code() :: non_neg_integer().
-type no_content_key() :: stream_id() | {push, non_neg_integer()}.

-record(state, {
    %% Underlying QUIC connection. `undefined' only in test state.
    quic_conn :: pid() | undefined,
    quic_ref :: reference() | undefined,

    %% Role: client or server
    role :: role(),

    %% Owner process (receives events)
    owner :: pid(),
    owner_monitor :: reference(),

    %% Critical unidirectional streams (local)
    local_control_stream :: stream_id() | undefined,
    local_encoder_stream :: stream_id() | undefined,
    local_decoder_stream :: stream_id() | undefined,

    %% Critical unidirectional streams (peer)
    peer_control_stream :: stream_id() | undefined,
    peer_encoder_stream :: stream_id() | undefined,
    peer_decoder_stream :: stream_id() | undefined,

    %% QPACK state
    qpack_encoder :: quic_qpack:state(),
    qpack_decoder :: quic_qpack:state(),

    %% Settings
    local_settings :: map(),
    peer_settings :: map() | undefined,
    settings_sent = false :: boolean(),
    settings_received = false :: boolean(),

    %% GOAWAY identifier we sent; the peer's is peer_goaway_id below.
    goaway_id :: stream_id() | undefined,
    %% Highest request stream a server accepted, if any.
    last_stream_id :: stream_id() | undefined,

    %% Request streams: StreamId -> #h3_stream{}
    streams = #{} :: #{stream_id() => #h3_stream{}},

    %% Next stream ID for client-initiated requests
    next_stream_id :: stream_id(),

    %% Pending data buffers for partial frame decoding
    stream_buffers = #{} :: #{stream_id() => quic_h3_buffer:buffer()},

    %% Pending uni stream type detection
    %% Value is binary() for regular streams, or {push_pending, binary()} for push streams
    uni_stream_buffers = #{} :: #{stream_id() => binary() | {push_pending, binary()}},

    %% Uni streams classified as unknown type; subsequent bytes are
    %% discarded per RFC 9114 §6.2.3.
    discarded_uni_streams = sets:new([{version, 2}]) :: sets:set(stream_id()),

    %% QPACK instruction buffers for partial instructions (RFC 9204 Section 4.5)
    encoder_buffer = <<>> :: quic_h3_buffer:buffer(),
    decoder_buffer = <<>> :: binary(),

    %% Blocked streams waiting for encoder instructions (RFC 9204 Section 2.2.2)
    %% Maps StreamId -> {RequiredInsertCount, HeaderBlock, Fin}
    %% Required Insert Count, the field section (HEADERS unless tagged) and
    %% the stream's FIN.
    blocked_streams = #{} :: #{
        stream_id() => {
            non_neg_integer(), binary() | {push_promise, non_neg_integer(), binary()}, boolean()
        }
    },

    %% Peer settings enforcement (RFC 9114 Section 7.2.4.1)
    peer_max_field_section_size = ?H3_DEFAULT_MAX_FIELD_SECTION_SIZE :: non_neg_integer(),
    peer_max_blocked_streams = 0 :: non_neg_integer(),
    peer_connect_enabled = false :: boolean(),

    %% Local settings enforcement (validate inbound data - RFC 9114 Section 7.2.4.1)
    local_max_field_section_size = ?H3_DEFAULT_MAX_FIELD_SECTION_SIZE :: non_neg_integer(),
    local_max_blocked_streams = 0 :: non_neg_integer(),

    %% Server-side push state (RFC 9114 Section 4.6)
    %% max_push_id: Maximum push ID allowed by client (from MAX_PUSH_ID frame)
    max_push_id :: non_neg_integer() | undefined,
    %% next_push_id: Next push ID to allocate for server push
    next_push_id = 0 :: non_neg_integer(),
    %% push_streams: Active push streams - maps PushId to {StreamId, #h3_stream{}}
    push_streams = #{} :: #{non_neg_integer() => {non_neg_integer(), #h3_stream{}}},

    %% Client-side push state (RFC 9114 Section 4.6)
    %% local_max_push_id: Maximum push ID we've sent to server
    local_max_push_id :: non_neg_integer() | undefined,
    %% promised_pushes: Push promises received - maps PushId to {RequestStreamId, Headers}
    promised_pushes = #{} :: #{non_neg_integer() => {non_neg_integer(), quic_h3:headers()}},
    %% received_pushes: Active push streams from server - maps PushId to a
    %% full #h3_stream{} so content-length / body / frame_state tracking
    %% matches regular request streams (RFC 9114 §4.1.2, §4.6).
    received_pushes = #{} :: #{non_neg_integer() => #h3_stream{}},
    %% local_cancelled_pushes: Set of push IDs we've cancelled
    local_cancelled_pushes = sets:new([{version, 2}]) :: sets:set(non_neg_integer()),
    %% last_accepted_push_id: highest push ID we have validated a
    %% PUSH_PROMISE for. Used on client-sent GOAWAY to compute the
    %% first-refused push ID monotonically, independent of whether the
    %% entry is still in promised_pushes or received_pushes.
    last_accepted_push_id :: non_neg_integer() | undefined,

    %% Per-stream handler registration (Option A for body data routing)
    %% Maps StreamId -> {Pid, MonitorRef} for streams with registered handlers
    stream_handlers = #{} :: #{stream_id() => {pid(), reference()}},
    %% Buffers data received before a handler registers. Sizes are charged
    %% sizes: payload plus ?H3_BUFFER_CHUNK_OVERHEAD per retained chunk.
    stream_data_buffers = #{} :: #{stream_id() => {[binary()], non_neg_integer(), boolean()}},
    %% What those buffers hold in total, kept as a counter so the admission
    %% check does not walk the map for every piece that arrives.
    buffered_bytes = 0 :: non_neg_integer(),
    %% What this connection will hold on the application's behalf, across
    %% all of its streams, before a handler registers to read a body.
    max_buffered_body = ?H3_MAX_BUFFERED_BODY :: non_neg_integer(),

    %% RFC 9220: extended CONNECT enabled locally (advertised in our SETTINGS).
    %% Used on the server side to validate inbound :protocol pseudo-headers.
    %% Placed at the end so prior tuple positions stay stable for tests.
    local_connect_enabled = false :: boolean(),

    %% Extension hook. When set, `handle_uni_stream_type/4' consults
    %% this function for unknown stream types and, on `claim', routes
    %% subsequent bytes to the owner as `{stream_type_*, ...}` events
    %% instead of discarding them.
    stream_type_handler ::
        fun((uni | bidi, stream_id(), non_neg_integer()) -> quic_h3:stream_claim())
        | undefined,

    %% Uni streams that the stream_type_handler claimed; maps StreamId
    %% to the advertised varint stream type so owner messages can
    %% include it.
    claimed_uni_streams = #{} :: #{stream_id() => non_neg_integer()},

    %% RFC 9297 HTTP Datagrams. Both sides must advertise
    %% SETTINGS_H3_DATAGRAM = 1 AND non-zero max_datagram_frame_size on
    %% their QUIC transport parameters for the extension to go live.
    h3_datagram_enabled = false :: boolean(),
    peer_h3_datagram_enabled = false :: boolean(),

    %% Peer-initiated bidi streams pending varint-peek classification.
    %% Populated when stream_type_handler is set so the handler can
    %% decide whether to claim the stream (e.g. WebTransport
    %% WT_BIDI_SIGNAL 0x41) or fall through to HTTP/3 request parsing.
    bidi_type_buffers = #{} :: #{stream_id() => binary()},

    %% Bidi streams the stream_type_handler claimed; maps StreamId to
    %% the advertised varint type.
    claimed_bidi_streams = #{} :: #{stream_id() => non_neg_integer()},

    %% Final-response HEADERS frames buffered until the first body chunk so
    %% they coalesce into one QUIC packet (StreamId -> encoded HEADERS frame).
    %% Placed at the end so prior tuple positions stay stable for tests.
    pending_response_headers = #{} :: #{stream_id() => binary()},

    %% Set in bootstrapping(cast, prime, ...) from quic:has_early_keys/1.
    has_early_keys = false :: boolean(),

    %% Set when {quic, _, {connected, _}} arrives. Used by early_data
    %% convergence logic to detect when 1-RTT is up.
    quic_connected = false :: boolean(),

    %% Why this connection is closing. Read by the `closing' enter clause,
    %% which is the only place the owner is told, so every transition into
    %% `closing' goes through close_with/2 to set it.
    close_reason = normal :: term(),

    %% Streams whose last write was refused with send_queue_full, with the
    %% process that made it: told `send_ready' once the QUIC send queue
    %% has drained.
    send_blocked = #{} :: #{stream_id() => pid()},

    %% GOAWAY identifier the peer sent. A different kind of number from
    %% goaway_id: a server names a stream, a client a push.
    peer_goaway_id :: non_neg_integer() | undefined,

    %% Server option defer_requests_until_settings: requests whose HEADERS
    %% complete before the peer's SETTINGS wait in deferred_requests,
    %% newest first, and are dispatched once SETTINGS are applied.
    defer_requests = false :: boolean(),
    deferred_requests = [] :: [{stream_id(), binary(), binary(), quic_qpack:headers()}],
    %% Same option: bytes of streams a stream_type_handler would see,
    %% held until SETTINGS and replayed in arrival order. held_streams has
    %% each stream's pieces, newest first, numbered from held_seq across
    %% the streams; held_bytes bounds them by max_buffered_body.
    held_streams = #{} :: #{stream_id() => [{pos_integer(), binary(), boolean()}]},
    held_seq = 0 :: non_neg_integer(),
    held_bytes = 0 :: non_neg_integer(),
    %% Option stream_reset_final_size: a claimed stream's reset reaches the
    %% owner with its final size.
    reset_final_size = false :: boolean(),
    %% Option notify_streams_available: the owner opens refused with
    %% stream_limit since its last notice (a request, open_bidi_stream/2,
    %% open_uni_stream/2), each told once an open of its kind would succeed.
    notify_streams = false :: boolean(),
    streams_wanted = [] :: [request | bidi | uni],
    %% Streams and pushes whose response ended on its HEADERS, oldest first in the queue.
    no_content_ended = {sets:new([{version, 2}]), queue:new()} ::
        {sets:set(no_content_key()), queue:queue(no_content_key())},
    %% Held streams answered in full, by monitor on the answering process.
    answered_unread = #{} :: #{reference() => stream_id()},
    %% The process each request was dispatched to, while its stream is known.
    request_handlers = #{} :: #{stream_id() => pid()},
    %% Bidirectional streams the peer opened that are not yet a request or
    %% claimed, with the code of a STOP_SENDING that came first. An entry
    %% goes with the stream's first use or its reset, so QUIC's stream
    %% limit bounds them.
    unread_streams = #{} :: #{stream_id() => open | {stopped, error_code()}},
    %% Claimed streams that may be over: only QUIC knows when what the
    %% owner writes on them is. Checked against QUIC every time there are
    %% sweep_claims_at of them.
    ending_claims = #{} :: #{stream_id() => true},
    sweep_claims_at = ?SWEEP_CLAIMS_MIN :: pos_integer(),
    %% As h3_stream.frame_await, for the control stream's buffer and for
    %% encoder_buffer.
    control_await = 0 :: non_neg_integer(),
    encoder_await = 0 :: non_neg_integer(),
    %% Server option `handler => none': the owner reads the bodies of the
    %% streams no handler registered for, and returns their credit.
    owner_reads = false :: boolean(),
    %% Server option request_end_stream: the request event says whether the
    %% request ended with its HEADERS.
    request_end_stream = false :: boolean(),
    %% Past this many messages waiting, the owner gets no datagram, and no
    %% notice of the peer's address until it has caught up.
    max_owner_queue = ?DEFAULT_MAX_OWNER_QUEUE :: pos_integer() | infinity,
    %% What the owner knows the peer's address to be, and what it is
    untold_address :: {Address :: term(), Address :: term()} | undefined
}).

%%====================================================================
%% API
%%====================================================================

%% @doc Start an HTTP/3 connection as a client.
-spec start_link(pid(), binary(), pos_integer()) ->
    {ok, pid()} | {error, term()}.
start_link(QuicConn, Host, Port) ->
    start_link(QuicConn, Host, Port, #{}).

%% @doc Start an HTTP/3 connection with options.
-spec start_link(pid(), binary(), pos_integer(), map()) ->
    {ok, pid()} | {error, term()}.
start_link(QuicConn, Host, Port, Opts) ->
    gen_statem:start_link(?MODULE, {client, QuicConn, Host, Port, Opts, self()}, []).

%% @doc Prime a client H3 connection after ownership transfer.
%%
%% Called by `quic_h3:connect/3' once `quic:set_owner_sync/2' returns
%% so the H3 process can inspect the underlying QUIC connection (via
%% `quic:has_early_keys/1') and route to either the 0-RTT `early_data'
%% path or the regular `awaiting_quic' wait.
-spec prime(pid()) -> ok.
prime(Conn) ->
    gen_statem:cast(Conn, prime).

%% @private
%% Make Conn, an H3 process the caller started, the owner of QuicConn.
%% A connection that has already closed refuses: Conn is stopped without
%% its exit reaching the caller, and the error is the connection's close
%% reason, `closed' when it gave none.
-spec take_over(pid(), pid()) -> ok | {error, term()}.
take_over(QuicConn, Conn) ->
    %% The connection can already be delivering: the server's control
    %% stream may be half in the caller's mailbox. hand_over/3 gets Conn
    %% that half before the rest.
    case quic_connection:hand_over(QuicConn, Conn, []) of
        ok ->
            ok;
        {error, Reason} ->
            stop_unlinked(Conn),
            {error, close_reason(QuicConn, Reason)}
    end.

%% Why the connection closed, from what it sent the caller, which drops
%% the rest.
close_reason(QuicConn, Reason) ->
    receive
        {quic, QuicConn, {closed, Closed}} -> close_reason(QuicConn, Closed);
        {quic, QuicConn, _} -> close_reason(QuicConn, Reason)
    after 0 ->
        Reason
    end.

stop_unlinked(Conn) ->
    unlink(Conn),
    try
        gen_statem:stop(Conn, shutdown, 5000)
    catch
        exit:_ -> ok
    end,
    receive
        {'EXIT', Conn, _} -> ok
    after 0 -> ok
    end,
    flush_events(Conn).

flush_events(Conn) ->
    receive
        {quic_h3, Conn, _} -> flush_events(Conn)
    after 0 -> ok
    end.

%% @doc Send a request (client only).
%% Returns the stream ID for tracking the response.
-spec request(pid(), [{binary(), binary()}]) ->
    {ok, stream_id()} | {error, term()}.
request(Conn, Headers) ->
    request(Conn, Headers, #{}).

-spec request(pid(), [{binary(), binary()}], map()) ->
    {ok, stream_id()} | {error, term()}.
request(Conn, Headers, Opts) ->
    gen_statem:call(Conn, {request, Headers, Opts}).

%% @doc Open a client-initiated bidirectional stream outside the H3
%% request/response flow. When `SignalType' is a non-negative integer,
%% the stream is pre-claimed so inbound data is delivered as
%% `stream_type_data' owner messages. When `undefined', behaves as a
%% plain unclaimed stream.
-spec open_bidi_stream(pid(), non_neg_integer() | undefined) ->
    {ok, stream_id()} | {error, term()}.
open_bidi_stream(Conn, SignalType) ->
    gen_statem:call(Conn, {open_bidi_stream, SignalType, auto}).

%% @doc See quic_h3:open_bidi_stream/3.
-spec open_bidi_stream(pid(), non_neg_integer(), auto | manual) ->
    {ok, stream_id()} | {error, term()}.
open_bidi_stream(Conn, SignalType, Flow) ->
    gen_statem:call(Conn, {open_bidi_stream, SignalType, Flow}).

%% @doc See quic_h3:open_uni_stream/2.
-spec open_uni_stream(pid(), non_neg_integer()) -> {ok, stream_id()} | {error, term()}.
open_uni_stream(Conn, StreamType) ->
    gen_statem:call(Conn, {open_uni_stream, StreamType}).

%% @doc Send a response (server only).
-spec send_response(pid(), stream_id(), pos_integer(), [{binary(), binary()}]) ->
    ok | {error, term()}.
send_response(Conn, StreamId, Status, Headers) ->
    gen_statem:call(Conn, {send_response, StreamId, Status, Headers}).

%% @doc Send a full response (status, headers and body) in one call (server only).
-spec respond(pid(), stream_id(), pos_integer(), [{binary(), binary()}], binary()) ->
    ok | {error, term()}.
respond(Conn, StreamId, Status, Headers, Body) ->
    gen_statem:call(Conn, {respond, StreamId, Status, Headers, Body}).

%% @doc Send body data on a stream.
-spec send_data(pid(), stream_id(), binary()) -> ok | {error, term()}.
send_data(Conn, StreamId, Data) ->
    send_data(Conn, StreamId, Data, false).

-spec send_data(pid(), stream_id(), binary(), boolean()) -> ok | {error, term()}.
send_data(Conn, StreamId, Data, Fin) ->
    gen_statem:call(Conn, {send_data, StreamId, Data, Fin}).

%% @doc Send trailers on a stream.
-spec send_trailers(pid(), stream_id(), [{binary(), binary()}]) ->
    ok | {error, term()}.
send_trailers(Conn, StreamId, Trailers) ->
    gen_statem:call(Conn, {send_trailers, StreamId, Trailers}).

%% @doc Cancel a stream.
-spec cancel_stream(pid(), stream_id()) -> ok.
cancel_stream(Conn, StreamId) ->
    cancel_stream(Conn, StreamId, ?H3_REQUEST_CANCELLED).

-spec cancel_stream(pid(), stream_id(), error_code()) -> ok.
cancel_stream(Conn, StreamId, ErrorCode) ->
    gen_statem:cast(Conn, {cancel_stream, StreamId, ErrorCode}).

%% @doc Initiate graceful shutdown.
-spec goaway(pid()) -> ok.
goaway(Conn) ->
    gen_statem:cast(Conn, goaway).

%% @doc Close the connection.
-spec close(pid()) -> ok.
close(Conn) ->
    gen_statem:cast(Conn, close).

%% @doc Close the connection, sending ErrorCode in CONNECTION_CLOSE.
-spec close(pid(), error_code()) -> ok.
close(Conn, ErrorCode) ->
    gen_statem:cast(Conn, {close, ErrorCode}).

%% @doc Get local settings.
-spec get_settings(pid()) -> map().
get_settings(Conn) ->
    gen_statem:call(Conn, get_settings).

%% @doc Get peer settings.
-spec get_peer_settings(pid()) -> map() | undefined.
get_peer_settings(Conn) ->
    gen_statem:call(Conn, get_peer_settings).

%% @doc Get the underlying QUIC connection pid.
-spec get_quic_conn(pid()) -> pid().
get_quic_conn(Conn) ->
    gen_statem:call(Conn, get_quic_conn).

%%====================================================================
%% Server Push API (RFC 9114 Section 4.6)
%%====================================================================

%% @doc Initiate a server push (server only).
%% Sends a PUSH_PROMISE on the request stream and allocates a push ID.
%% Returns the push ID for subsequent send_push_response/send_push_data calls.
-spec push(pid(), stream_id(), [{binary(), binary()}]) ->
    {ok, non_neg_integer()} | {error, term()}.
push(Conn, RequestStreamId, Headers) ->
    gen_statem:call(Conn, {push, RequestStreamId, Headers}).

%% @doc Send response headers on a push stream (server only).
-spec send_push_response(pid(), non_neg_integer(), pos_integer(), [{binary(), binary()}]) ->
    ok | {error, term()}.
send_push_response(Conn, PushId, Status, Headers) ->
    gen_statem:call(Conn, {send_push_response, PushId, Status, Headers}).

%% @doc Send data on a push stream (server only).
-spec send_push_data(pid(), non_neg_integer(), binary(), boolean()) ->
    ok | {error, term()}.
send_push_data(Conn, PushId, Data, Fin) ->
    gen_statem:call(Conn, {send_push_data, PushId, Data, Fin}).

%%====================================================================
%% Client Push API
%%====================================================================

%% @doc Set the maximum push ID (client only).
%% This enables server push up to the specified push ID.
-spec set_max_push_id(pid(), non_neg_integer()) -> ok | {error, term()}.
set_max_push_id(Conn, MaxPushId) ->
    gen_statem:call(Conn, {set_max_push_id, MaxPushId}).

%% @doc Cancel a push (client only).
%% Sends CANCEL_PUSH to tell server we don't want this push.
-spec cancel_push(pid(), non_neg_integer()) -> ok.
cancel_push(Conn, PushId) ->
    gen_statem:cast(Conn, {cancel_push, PushId}).

%% @doc Send an HTTP Datagram (RFC 9297) associated with a request stream.
-spec send_datagram(pid(), stream_id(), iodata()) -> ok | {error, term()}.
send_datagram(Conn, StreamId, Data) ->
    gen_statem:call(Conn, {send_h3_datagram, StreamId, Data}).

%% @doc Whether both sides negotiated RFC 9297 support.
-spec h3_datagrams_enabled(pid()) -> boolean().
h3_datagrams_enabled(Conn) ->
    gen_statem:call(Conn, h3_datagrams_enabled).

%% @doc Max payload we can fit in one H3 DATAGRAM for this stream, given
%% the peer's max_datagram_frame_size minus the quarter-stream-id prefix.
%% Returns 0 if RFC 9297 isn't live.
-spec max_datagram_size(pid(), stream_id()) -> non_neg_integer().
max_datagram_size(Conn, StreamId) ->
    gen_statem:call(Conn, {h3_max_datagram_size, StreamId}).

%% @doc Register a handler process to receive stream data.
%% The handler will receive `{quic_h3, Conn, {data, StreamId, Data, Fin}}' messages.
%% Any data buffered before registration is returned.
%% @see set_stream_handler/4
-spec set_stream_handler(pid(), stream_id(), pid()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, HandlerPid) ->
    set_stream_handler(Conn, StreamId, HandlerPid, #{}).

%% @doc Register a handler with options.
%% Options:
%%   - drain_buffer: If true (default), returns buffered data instead of sending as messages
%% @returns ok if no buffered data, {ok, BufferedChunks} if data was buffered,
%%          or {error, Reason} on failure
-spec set_stream_handler(pid(), stream_id(), pid(), map()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, HandlerPid, Opts) ->
    gen_statem:call(Conn, {set_stream_handler, StreamId, HandlerPid, Opts}).

%% @doc Unregister a stream handler.
%% Future data will be sent to the connection owner.
-spec unset_stream_handler(pid(), stream_id()) -> ok.
unset_stream_handler(Conn, StreamId) ->
    gen_statem:call(Conn, {unset_stream_handler, StreamId}).

%% @doc Return Bytes of receive credit on a manual request or claimed stream.
-spec consume(pid(), stream_id(), non_neg_integer()) -> ok | {error, term()}.
consume(Conn, StreamId, Bytes) when is_integer(Bytes), Bytes >= 0 ->
    gen_statem:call(Conn, {consume, StreamId, Bytes}).

%%====================================================================
%% gen_statem callbacks
%%====================================================================

callback_mode() ->
    [state_functions, state_enter].

init({client, QuicConn, _Host, _Port, Opts, Owner}) ->
    process_flag(trap_exit, true),
    MonRef = monitor(process, Owner),
    QuicRef = monitor(process, QuicConn),

    LocalSettings = maps:merge(quic_h3_frame:default_settings(), maps:get(settings, Opts, #{})),
    MaxTableCapacity = maps:get(qpack_max_table_capacity, LocalSettings, 0),
    LocalMaxFieldSize = maps:get(
        max_field_section_size, LocalSettings, ?H3_DEFAULT_MAX_FIELD_SECTION_SIZE
    ),
    LocalMaxBlocked = maps:get(qpack_blocked_streams, LocalSettings, 0),
    LocalConnectEnabled = maps:get(enable_connect_protocol, LocalSettings, 0) =:= 1,
    StreamTypeHandler = maps:get(stream_type_handler, Opts, undefined),
    H3DatagramEnabled = maps:get(h3_datagram_enabled, Opts, false),
    MaxBufferedBody = maps:get(max_buffered_body, Opts, ?H3_MAX_BUFFERED_BODY),

    State = #state{
        quic_conn = QuicConn,
        quic_ref = QuicRef,
        role = client,
        owner = Owner,
        owner_monitor = MonRef,
        local_settings = LocalSettings,
        %% Encoder starts static: its dynamic table is enabled only once the
        %% peer's SETTINGS are applied (apply_peer_settings/2), never from our
        %% local settings, so 0-RTT early-data requests stay static-only until
        %% the server's remembered capacity is known (RFC 9114 §7.2.4.2). The
        %% decoder carries what we advertised as its ceiling: RFC 9204 §3.2.2
        %% starts the table at zero capacity, and only the peer's Set Dynamic
        %% Table Capacity opens it, up to that ceiling.
        qpack_encoder = quic_qpack:new(#{max_allowed_capacity => MaxTableCapacity}),
        qpack_decoder = quic_qpack:new(#{
            max_allowed_capacity => MaxTableCapacity,
            never_indexed => maps:get(qpack_never_indexed, Opts, false)
        }),
        % Client uses even stream IDs (0, 4, 8, ...)
        next_stream_id = 0,
        local_max_field_section_size = LocalMaxFieldSize,
        local_max_blocked_streams = LocalMaxBlocked,
        local_connect_enabled = LocalConnectEnabled,
        stream_type_handler = StreamTypeHandler,
        reset_final_size = maps:get(stream_reset_final_size, Opts, false),
        notify_streams = maps:get(notify_streams_available, Opts, false),
        max_owner_queue = maps:get(max_owner_queue, Opts, ?DEFAULT_MAX_OWNER_QUEUE),
        h3_datagram_enabled = H3DatagramEnabled,
        max_buffered_body = MaxBufferedBody
    },

    %% Client starts in `bootstrapping' and waits for the
    %% `prime' cast from quic_h3:connect/3 (sent after
    %% quic:set_owner_sync/2 completes). The prime handler
    %% then routes to early_data (0-RTT) or awaiting_quic.
    {ok, bootstrapping, State};
init({server, QuicConn, Opts, Owner}) ->
    process_flag(trap_exit, true),
    MonRef = monitor(process, Owner),
    QuicRef = monitor(process, QuicConn),

    LocalSettings = maps:merge(quic_h3_frame:default_settings(), maps:get(settings, Opts, #{})),
    MaxTableCapacity = maps:get(qpack_max_table_capacity, LocalSettings, 0),
    LocalMaxFieldSize = maps:get(
        max_field_section_size, LocalSettings, ?H3_DEFAULT_MAX_FIELD_SECTION_SIZE
    ),
    LocalMaxBlocked = maps:get(qpack_blocked_streams, LocalSettings, 0),
    LocalConnectEnabled = maps:get(enable_connect_protocol, LocalSettings, 0) =:= 1,
    Handler = maps:get(handler, Opts, undefined),
    StreamTypeHandler = maps:get(stream_type_handler, Opts, undefined),
    H3DatagramEnabled = maps:get(h3_datagram_enabled, Opts, false),
    MaxBufferedBody = maps:get(max_buffered_body, Opts, ?H3_MAX_BUFFERED_BODY),
    DeferRequests = maps:get(defer_requests_until_settings, Opts, false),

    State = #state{
        quic_conn = QuicConn,
        quic_ref = QuicRef,
        role = server,
        owner = Owner,
        owner_monitor = MonRef,
        local_settings = LocalSettings,
        %% Encoder starts static: its dynamic table is enabled only once the
        %% peer's SETTINGS are applied (apply_peer_settings/2), never from our
        %% local settings, so 0-RTT early-data requests stay static-only until
        %% the server's remembered capacity is known (RFC 9114 §7.2.4.2). The
        %% decoder carries what we advertised as its ceiling: RFC 9204 §3.2.2
        %% starts the table at zero capacity, and only the peer's Set Dynamic
        %% Table Capacity opens it, up to that ceiling.
        qpack_encoder = quic_qpack:new(#{max_allowed_capacity => MaxTableCapacity}),
        qpack_decoder = quic_qpack:new(#{
            max_allowed_capacity => MaxTableCapacity,
            never_indexed => maps:get(qpack_never_indexed, Opts, false)
        }),
        % Server uses odd stream IDs (1, 5, 9, ...)
        next_stream_id = 1,
        local_max_field_section_size = LocalMaxFieldSize,
        local_max_blocked_streams = LocalMaxBlocked,
        local_connect_enabled = LocalConnectEnabled,
        stream_type_handler = StreamTypeHandler,
        reset_final_size = maps:get(stream_reset_final_size, Opts, false),
        notify_streams = maps:get(notify_streams_available, Opts, false),
        max_owner_queue = maps:get(max_owner_queue, Opts, ?DEFAULT_MAX_OWNER_QUEUE),
        h3_datagram_enabled = H3DatagramEnabled,
        max_buffered_body = MaxBufferedBody,
        defer_requests = DeferRequests,
        owner_reads = Handler =:= none,
        request_end_stream = maps:get(request_end_stream, Opts, false)
    },

    %% Store handler in process dictionary for server. `none' leaves the
    %% requests to the owner.
    case Handler of
        undefined -> ok;
        none -> ok;
        _ -> put(h3_handler, Handler)
    end,

    %% Start in awaiting_quic - wait for QUIC connected notification
    %% H3 streams should not be opened until QUIC connection is established
    {ok, awaiting_quic, State}.

%% A connection that crashes stops the handlers of its requests, unless
%% registered for their stream; a clean stop leaves them to finish.
terminate(Reason, _StateName, #state{quic_conn = QuicConn} = State) ->
    _ =
        case clean_stop(Reason) of
            true -> State;
            false -> stop_request_handlers(State)
        end,
    quic:safe_close(QuicConn),
    ok.

clean_stop(normal) -> true;
clean_stop(shutdown) -> true;
clean_stop({shutdown, _}) -> true;
clean_stop(_) -> false.

code_change(_OldVsn, StateName, State, _Extra) ->
    {ok, StateName, State}.

%% Crash reports and sys:get_status/1 show no key, secret or PSK, and
%% nothing the application sent or received: field values, paths and
%% body data appear as their size.
-spec format_status(gen_statem:format_status()) -> gen_statem:format_status().
format_status(Status) ->
    Keys = [data, queue, postponed, log],
    quic_redact:status(
        maps:map(
            fun(K, V) ->
                case lists:member(K, Keys) of
                    true -> sizes(V);
                    false -> V
                end
            end,
            Status
        ),
        Keys
    ).

%% Every binary in a term replaced by its size.
sizes(B) when is_binary(B) ->
    {bytes, byte_size(B)};
sizes([H | T]) ->
    [sizes(H) | sizes(T)];
sizes(T) when is_tuple(T) ->
    list_to_tuple([sizes(E) || E <- tuple_to_list(T)]);
sizes(M) when is_map(M) ->
    maps:from_list([{sizes(K), sizes(V)} || K := V <- M]);
sizes(Other) ->
    Other.

%%====================================================================
%% State: bootstrapping
%% Wait for `prime' cast from quic_h3:connect/3 (sent after
%% set_owner_sync returns) before deciding between 0-RTT and
%% fresh-handshake paths.
%%====================================================================

bootstrapping(enter, _OldState, _State) ->
    keep_state_and_data;
bootstrapping(cast, prime, #state{quic_conn = QuicConn} = State) ->
    case quic:has_early_keys(QuicConn) of
        true ->
            {next_state, early_data, State#state{has_early_keys = true}};
        false ->
            {next_state, awaiting_quic, State}
    end;
bootstrapping({call, _From}, {request, _Headers, _Opts}, _State) ->
    {keep_state_and_data, [postpone]};
bootstrapping({call, From}, get_settings, #state{local_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
bootstrapping({call, From}, get_peer_settings, #state{peer_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
bootstrapping({call, From}, get_quic_conn, #state{quic_conn = QuicConn}) ->
    {keep_state_and_data, [{reply, From, QuicConn}]};
bootstrapping(cast, close, State) ->
    close_with(normal, State);
bootstrapping(cast, {close, ErrorCode}, State) ->
    close_with_code(ErrorCode, State);
bootstrapping(info, {'DOWN', Ref, process, _, _}, #state{owner_monitor = Ref} = State) ->
    close_with(owner_down, State);
bootstrapping(info, {'DOWN', Ref, process, _, Reason}, #state{quic_ref = Ref} = State) ->
    handle_quic_down(Reason, State);
bootstrapping(
    info,
    {quic, QC, {early_data_rejected, StreamIds}},
    #state{quic_conn = QC} = State
) ->
    {keep_state, forward_early_data_rejected(StreamIds, State)};
bootstrapping(
    info,
    {quic, QC, {session_ticket, T}},
    #state{quic_conn = QC} = State
) ->
    ok = forward_session_ticket(T, State),
    keep_state_and_data;
bootstrapping(
    {call, From},
    early_data_accepted,
    #state{quic_conn = QC} = _State
) ->
    {keep_state_and_data, [{reply, From, quic:early_data_accepted(QC)}]};
%% Postpone QUIC events that can race ahead of `prime' when QUIC resumes
%% (0-RTT/1-RTT handshake completes) before the application has had a
%% chance to cast `prime'. Without postponing, the catch-all clause
%% below would silently drop these and strand the H3 FSM in a state
%% that waits for them to arrive again. RFC 9114 §3.3 ordering.
bootstrapping(info, {quic, QC, {connected, _}}, #state{quic_conn = QC}) ->
    {keep_state_and_data, [postpone]};
bootstrapping(info, {quic, QC, Event}, #state{quic_conn = QC}) when ?IS_STREAM_EVENT(Event) ->
    {keep_state_and_data, [postpone]};
bootstrapping(info, {quic, QC, {peer_address_changed, Old, New}}, #state{quic_conn = QC} = State) ->
    tell_peer_address(Old, New, State);
bootstrapping({timeout, peer_address}, retry, State) ->
    retry_peer_address(State);
bootstrapping(info, {quic, QC, {error, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
bootstrapping(info, {quic, QC, {closed, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
bootstrapping({call, From}, Call, State) when ?STREAM_CALL(Call) ->
    stream_call(From, Call, State);
bootstrapping(_EventType, _Event, _State) ->
    keep_state_and_data.

%% RFC 9110 Section 9.2.1 names the safe methods. Any other, or one we
%% do not know, is sent as 0-RTT only when the caller says so.
early_data_allowed(_Headers, #{early_data := true}) ->
    true;
early_data_allowed(Headers, _Opts) ->
    case lists:keyfind(<<":method">>, 1, Headers) of
        false ->
            %% Malformed: let send_request refuse it now.
            true;
        Field ->
            lists:member(element(2, Field), [<<"GET">>, <<"HEAD">>, <<"OPTIONS">>, <<"TRACE">>])
    end.

early_request(From, Headers, Opts, State) ->
    case send_request(Headers, Opts, State) of
        {ok, StreamId, State1} ->
            {keep_state, State1, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, want_streams(request, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]};
        {error, Reason, State1} ->
            {keep_state, State1, [{reply, From, {error, Reason}}]}
    end.

%%====================================================================
%% State: early_data
%% Open critical H3 streams and send SETTINGS as 0-RTT data. Accept
%% request calls and forward HEADERS as 0-RTT. Converge to connected
%% when both QUIC has handshaked AND peer SETTINGS has arrived.
%% RFC 9114 §6.2.1 (SETTINGS-first), §7.2.4.2 (0-RTT initialization).
%% RFC 8470 Section 4: a request that is not safe to replay waits for
%% the handshake unless the caller asked for early data.
%%====================================================================

early_data(enter, _OldState, State) ->
    case start_critical_streams(State) of
        {ok, State1} ->
            {keep_state, State1};
        {error, Reason, State1} when Reason =:= not_connected; Reason =:= unknown_stream ->
            %% 0-RTT was rejected meanwhile. `h3_connecting' opens the rest.
            {keep_state, State1};
        {error, Reason, State1} ->
            critical_streams_failed(Reason, State1)
    end;
early_data({call, From}, {request, Headers, Opts}, #state{role = client} = State) ->
    case early_data_allowed(Headers, Opts) of
        true -> early_request(From, Headers, Opts, State);
        false -> {keep_state_and_data, [postpone]}
    end;
early_data({call, From}, {request, _Headers, _Opts}, #state{role = server}) ->
    {keep_state_and_data, [{reply, From, {error, server_cannot_request}}]};
early_data(info, {quic, _QuicConn, Event}, #state{settings_sent = false}) when
    ?IS_STREAM_EVENT(Event)
->
    %% The rejection of 0-RTT took the critical streams with it (RFC 9001
    %% Section 4.6.2). `h3_connecting' opens them again.
    {keep_state_and_data, [postpone]};
early_data(
    info,
    {quic, QuicConn, {stream_data, StreamId, Data, Fin}},
    #state{quic_conn = QuicConn} = State
) ->
    case handle_stream_data(StreamId, Data, Fin, State) of
        {ok, State1} ->
            maybe_transition_from_early_data(State1);
        {transition, goaway_received, State1} ->
            {next_state, goaway_received, State1};
        {error, Reason, State1} ->
            handle_connection_error(Reason, State1)
    end;
early_data(info, {quic, QC, {stream_opened, StreamId}}, #state{quic_conn = QC} = State) ->
    {keep_state, stream_opened(StreamId, State)};
early_data(info, {forget_claims, Gone}, State) ->
    {keep_state, forget_claims(Gone, State)};
early_data(
    info,
    {quic, QuicConn, {stream_reset, StreamId, ErrorCode}},
    #state{quic_conn = QuicConn} = State
) ->
    handle_peer_reset(StreamId, ErrorCode, undefined, State);
early_data(
    info,
    {quic, QuicConn, {stream_reset, StreamId, ErrorCode, FinalSize}},
    #state{quic_conn = QuicConn} = State
) ->
    handle_peer_reset(StreamId, ErrorCode, FinalSize, State);
early_data(
    info,
    {quic, QuicConn, {stop_sending, StreamId, ErrorCode}},
    #state{quic_conn = QuicConn} = State
) ->
    {keep_state, handle_peer_stop_sending(StreamId, ErrorCode, State)};
early_data(info, {quic, QuicConn, {connected, _Info}}, #state{quic_conn = QuicConn} = State) ->
    maybe_transition_from_early_data(State#state{quic_connected = true});
early_data({call, From}, get_settings, #state{local_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
early_data({call, From}, get_peer_settings, #state{peer_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
early_data({call, From}, get_quic_conn, #state{quic_conn = QuicConn}) ->
    {keep_state_and_data, [{reply, From, QuicConn}]};
early_data(cast, close, State) ->
    close_with(normal, State);
early_data(cast, {close, ErrorCode}, State) ->
    close_with_code(ErrorCode, State);
early_data(info, {quic, QC, {streams_available, Dir}}, #state{quic_conn = QC} = State) ->
    tell_streams_available(Dir, State);
early_data(info, {quic, QC, send_ready}, #state{quic_conn = QC} = State) ->
    {keep_state, tell_send_ready(State)};
early_data(info, {'DOWN', Ref, process, _, _}, #state{owner_monitor = Ref} = State) ->
    close_with(owner_down, State);
early_data(info, {'DOWN', Ref, process, _, Reason}, #state{quic_ref = Ref} = State) ->
    handle_quic_down(Reason, State);
early_data(info, {'DOWN', Ref, process, _Pid, _Reason}, State) ->
    handler_down(Ref, State);
early_data(
    info,
    {quic, QC, {session_ticket, T}},
    #state{quic_conn = QC} = State
) ->
    ok = forward_session_ticket(T, State),
    keep_state_and_data;
early_data(
    info,
    {quic, QC, {early_data_rejected, StreamIds}},
    #state{quic_conn = QC} = State
) ->
    {keep_state, forward_early_data_rejected(StreamIds, State)};
early_data(
    {call, From},
    early_data_accepted,
    #state{quic_conn = QC} = _State
) ->
    {keep_state_and_data, [{reply, From, quic:early_data_accepted(QC)}]};
early_data(info, {quic, QC, {peer_address_changed, Old, New}}, #state{quic_conn = QC} = State) ->
    tell_peer_address(Old, New, State);
early_data({timeout, peer_address}, retry, State) ->
    retry_peer_address(State);
early_data(info, {quic, QC, {error, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
early_data(info, {quic, QC, {closed, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
early_data({call, From}, Call, State) when ?STREAM_CALL(Call) ->
    stream_call(From, Call, State);
early_data({call, _From}, _Call, _State) ->
    %% As in `h3_connecting': an early request can have a body.
    {keep_state_and_data, [postpone]};
early_data(_EventType, _Event, _State) ->
    keep_state_and_data.

%% Convergence helper. Both flags must be true to advance to connected;
%% if only quic_connected is true, hand off to h3_connecting which
%% already knows how to wait for peer SETTINGS.
maybe_transition_from_early_data(
    #state{quic_connected = true, settings_received = true} = State
) ->
    {next_state, connected, State};
maybe_transition_from_early_data(#state{quic_connected = true} = State) ->
    {next_state, h3_connecting, State};
maybe_transition_from_early_data(State) ->
    {keep_state, State}.

%%====================================================================
%% State: awaiting_quic
%% Wait for QUIC connection to be established before opening H3 streams
%%====================================================================

awaiting_quic(enter, _OldState, _State) ->
    %% Wait for QUIC connected notification (ownership transferred by quic_h3:connect)
    keep_state_and_data;
%% Match on quic_conn pid, not quic_ref (which is a monitor reference)
awaiting_quic(info, {quic, QuicConn, {connected, _Info}}, #state{quic_conn = QuicConn} = State) ->
    %% QUIC is ready - transition to h3_connecting to open H3 streams
    {next_state, h3_connecting, State};
%% Postpone stream events received before we're ready
awaiting_quic(info, {quic, QuicConn, Event}, #state{quic_conn = QuicConn}) when
    ?IS_STREAM_EVENT(Event)
->
    {keep_state_and_data, [postpone]};
awaiting_quic({call, From}, {request, _Headers, _Opts}, _State) ->
    {keep_state_and_data, [{reply, From, {error, not_connected}}]};
awaiting_quic({call, From}, get_settings, #state{local_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
awaiting_quic({call, From}, get_peer_settings, #state{peer_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
awaiting_quic({call, From}, get_quic_conn, #state{quic_conn = QuicConn}) ->
    {keep_state_and_data, [{reply, From, QuicConn}]};
awaiting_quic(cast, close, State) ->
    close_with(normal, State);
awaiting_quic(cast, {close, ErrorCode}, State) ->
    close_with_code(ErrorCode, State);
awaiting_quic(info, {'DOWN', Ref, process, _, _}, #state{owner_monitor = Ref} = State) ->
    close_with(owner_down, State);
awaiting_quic(info, {'DOWN', Ref, process, _, Reason}, #state{quic_ref = Ref} = State) ->
    handle_quic_down(Reason, State);
awaiting_quic(
    info,
    {quic, QC, {session_ticket, T}},
    #state{quic_conn = QC} = State
) ->
    ok = forward_session_ticket(T, State),
    keep_state_and_data;
awaiting_quic(
    info,
    {quic, QC, {early_data_rejected, StreamIds}},
    #state{quic_conn = QC} = State
) ->
    {keep_state, forward_early_data_rejected(StreamIds, State)};
awaiting_quic(
    {call, From},
    early_data_accepted,
    #state{quic_conn = QC} = _State
) ->
    {keep_state_and_data, [{reply, From, quic:early_data_accepted(QC)}]};
awaiting_quic(info, {quic, QC, {peer_address_changed, Old, New}}, #state{quic_conn = QC} = State) ->
    tell_peer_address(Old, New, State);
awaiting_quic({timeout, peer_address}, retry, State) ->
    retry_peer_address(State);
awaiting_quic(info, {quic, QC, {error, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
awaiting_quic(info, {quic, QC, {closed, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
awaiting_quic({call, From}, Call, State) when ?STREAM_CALL(Call) ->
    stream_call(From, Call, State);
awaiting_quic(_EventType, _Event, _State) ->
    keep_state_and_data.

%%====================================================================
%% State: h3_connecting
%% Open critical H3 streams and exchange SETTINGS
%%====================================================================

h3_connecting(enter, _OldState, #state{settings_sent = true} = _State) ->
    %% Critical streams were already opened and SETTINGS already sent
    %% during the early_data state. Re-running open_critical_streams/1
    %% here would open a second control stream (plus extra QPACK
    %% streams) and emit a second SETTINGS frame, which RFC 9114 §6.2.1
    %% forbids (H3_STREAM_CREATION_ERROR).
    keep_state_and_data;
h3_connecting(enter, _OldState, State) ->
    %% Open critical streams and send SETTINGS
    case start_critical_streams(State) of
        {ok, State1} -> {keep_state, State1};
        {error, Reason, State1} -> critical_streams_failed(Reason, State1)
    end;
h3_connecting(
    info,
    {quic, QuicConn, {stream_data, StreamId, Data, Fin}},
    #state{quic_conn = QuicConn} = State
) ->
    case handle_stream_data(StreamId, Data, Fin, State) of
        {ok, State1} ->
            maybe_transition_connected(State1);
        {transition, goaway_received, State1} ->
            %% GOAWAY received during connecting - transition to goaway_received
            {next_state, goaway_received, State1};
        {error, Reason, State1} ->
            handle_connection_error(Reason, State1)
    end;
h3_connecting(info, {quic, QC, {stream_opened, StreamId}}, #state{quic_conn = QC} = State) ->
    {keep_state, stream_opened(StreamId, State)};
h3_connecting(info, {forget_claims, Gone}, State) ->
    {keep_state, forget_claims(Gone, State)};
h3_connecting(
    info,
    {quic, QuicConn, {stream_reset, StreamId, ErrorCode}},
    #state{quic_conn = QuicConn} = State
) ->
    handle_peer_reset(StreamId, ErrorCode, undefined, State);
h3_connecting(
    info,
    {quic, QuicConn, {stream_reset, StreamId, ErrorCode, FinalSize}},
    #state{quic_conn = QuicConn} = State
) ->
    handle_peer_reset(StreamId, ErrorCode, FinalSize, State);
h3_connecting(
    info,
    {quic, QuicConn, {stop_sending, StreamId, ErrorCode}},
    #state{quic_conn = QuicConn} = State
) ->
    {keep_state, handle_peer_stop_sending(StreamId, ErrorCode, State)};
h3_connecting({call, _From}, {request, _Headers, _Opts}, #state{has_early_keys = true}) ->
    %% Came from early_data with the handshake done and the peer's
    %% SETTINGS still to come: a request held there stays held.
    {keep_state_and_data, [postpone]};
h3_connecting({call, From}, {request, _Headers, _Opts}, _State) ->
    %% Can't send requests until connected
    {keep_state_and_data, [{reply, From, {error, not_connected}}]};
h3_connecting({call, From}, get_settings, #state{local_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
h3_connecting({call, From}, get_peer_settings, #state{peer_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
h3_connecting({call, From}, get_quic_conn, #state{quic_conn = QuicConn}) ->
    {keep_state_and_data, [{reply, From, QuicConn}]};
h3_connecting(cast, close, State) ->
    close_with(normal, State);
h3_connecting(cast, {close, ErrorCode}, State) ->
    close_with_code(ErrorCode, State);
h3_connecting(info, {quic, QC, send_ready}, #state{quic_conn = QC} = State) ->
    {keep_state, tell_send_ready(State)};
h3_connecting(info, {'DOWN', Ref, process, _, _}, #state{owner_monitor = Ref} = State) ->
    close_with(owner_down, State);
h3_connecting(info, {'DOWN', Ref, process, _, Reason}, #state{quic_ref = Ref} = State) ->
    handle_quic_down(Reason, State);
h3_connecting(info, {'DOWN', Ref, process, _Pid, _Reason}, State) ->
    handler_down(Ref, State);
h3_connecting(
    info,
    {quic, QC, {session_ticket, T}},
    #state{quic_conn = QC} = State
) ->
    ok = forward_session_ticket(T, State),
    keep_state_and_data;
h3_connecting(
    info,
    {quic, QC, {early_data_rejected, StreamIds}},
    #state{quic_conn = QC} = State
) ->
    {keep_state, forward_early_data_rejected(StreamIds, State)};
h3_connecting(
    {call, From},
    early_data_accepted,
    #state{quic_conn = QC} = _State
) ->
    {keep_state_and_data, [{reply, From, quic:early_data_accepted(QC)}]};
h3_connecting(info, {quic, QC, {peer_address_changed, Old, New}}, #state{quic_conn = QC} = State) ->
    tell_peer_address(Old, New, State);
h3_connecting({timeout, peer_address}, retry, State) ->
    retry_peer_address(State);
h3_connecting(info, {quic, QC, {error, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
h3_connecting(info, {quic, QC, {closed, Reason}}, #state{quic_conn = QC} = State) ->
    handle_quic_failed(Reason, State);
h3_connecting({call, From}, Call, State) when ?STREAM_CALL(Call) ->
    stream_call(From, Call, State);
h3_connecting(EventType, Event, _State) when
    element(1, EventType) =:= call; Event =:= goaway
->
    %% A request can come before the peer's SETTINGS, on another stream, and
    %% be answered at once (RFC 9114 Section 7.2.4.2). Left unanswered, the
    %% caller would wait for good.
    {keep_state_and_data, [postpone]};
h3_connecting(_EventType, _Event, _State) ->
    keep_state_and_data.

%%====================================================================
%% State: connected
%%====================================================================

connected(enter, _OldState, #state{owner = Owner} = State) ->
    Owner ! {quic_h3, self(), connected},
    {keep_state, State};
connected(
    info,
    {quic, QuicConn, {stream_data, StreamId, Data, Fin}},
    #state{quic_conn = QuicConn} = State
) ->
    case handle_stream_data(StreamId, Data, Fin, State) of
        {ok, State1} ->
            {keep_state, State1};
        {transition, goaway_received, State1} ->
            %% GOAWAY received - transition to goaway_received
            {next_state, goaway_received, State1};
        {error, Reason, State1} ->
            handle_connection_error(Reason, State1)
    end;
connected({call, From}, {request, Headers, Opts}, #state{role = client} = State) ->
    case send_request(Headers, Opts, State) of
        {ok, StreamId, State1} ->
            {keep_state, State1, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, want_streams(request, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]};
        {error, Reason, State1} ->
            {keep_state, State1, [{reply, From, {error, Reason}}]}
    end;
connected({call, From}, {request, _Headers, _Opts}, #state{role = server}) ->
    {keep_state_and_data, [{reply, From, {error, server_cannot_request}}]};
connected(cast, goaway, State) ->
    case send_goaway(State) of
        {ok, State1} ->
            {next_state, goaway_sent, State1};
        {error, Reason} ->
            close_with({goaway_failed, Reason}, State)
    end;
connected(EventType, Event, State) ->
    live_event(EventType, Event, State).

%%====================================================================
%% State: goaway_sent
%%====================================================================

goaway_sent(enter, _OldState, #state{owner = Owner, goaway_id = GoawayId}) ->
    Owner ! {quic_h3, self(), {goaway_sent, GoawayId}},
    keep_state_and_data;
goaway_sent(
    info,
    {quic, QuicConn, {stream_data, StreamId, Data, Fin}},
    #state{quic_conn = QuicConn} = State
) ->
    %% Continue processing existing streams
    case handle_stream_data(StreamId, Data, Fin, State) of
        {ok, State1} ->
            maybe_close_if_drained(State1);
        {transition, goaway_received, State1} ->
            %% Both sides are now draining; the rules are the same here.
            tell_peer_goaway(State1),
            maybe_close_if_drained(State1);
        {error, Reason, State1} ->
            handle_connection_error(Reason, State1)
    end;
goaway_sent({call, From}, {request, _Headers, _Opts}, _State) ->
    {keep_state_and_data, [{reply, From, {error, goaway_sent}}]};
goaway_sent(EventType, Event, State) ->
    live_event(EventType, Event, State).

%%====================================================================
%% State: goaway_received
%%====================================================================

goaway_received(enter, _OldState, State) ->
    tell_peer_goaway(State),
    keep_state_and_data;
goaway_received(
    info,
    {quic, QuicConn, {stream_data, StreamId, Data, Fin}},
    #state{quic_conn = QuicConn} = State
) ->
    case handle_stream_data(StreamId, Data, Fin, State) of
        {ok, State1} ->
            maybe_close_if_drained(State1);
        {error, Reason, State1} ->
            handle_connection_error(Reason, State1)
    end;
goaway_received({call, From}, {request, _Headers, _Opts}, _State) ->
    {keep_state_and_data, [{reply, From, {error, goaway_received}}]};
goaway_received(cast, goaway, #state{goaway_id = undefined, owner = Owner} = State) ->
    %% RFC 9114 Section 5.2: an endpoint may answer a GOAWAY with its own.
    case send_goaway(State) of
        {ok, #state{goaway_id = Id} = State1} ->
            Owner ! {quic_h3, self(), {goaway_sent, Id}},
            {keep_state, State1};
        {error, Reason} ->
            close_with({goaway_failed, Reason}, State)
    end;
goaway_received(EventType, Event, State) ->
    live_event(EventType, Event, State).

%%====================================================================
%% Events shared by connected, goaway_sent and goaway_received
%%====================================================================

%% RFC 9114 Section 5.2: streams below the GOAWAY identifier keep running
%% after a GOAWAY, so everything that acts on an existing stream is handled
%% the same way in all three states. Only new requests differ.
live_event(info, {quic, QC, {stream_opened, StreamId}}, #state{quic_conn = QC} = State) ->
    {keep_state, stream_opened(StreamId, State)};
live_event(info, {forget_claims, Gone}, State) ->
    {keep_state, forget_claims(Gone, State)};
live_event(
    info,
    {quic, QuicConn, {stream_reset, StreamId, ErrorCode}},
    #state{quic_conn = QuicConn} = State
) ->
    handle_peer_reset(StreamId, ErrorCode, undefined, State);
live_event(
    info,
    {quic, QuicConn, {stream_reset, StreamId, ErrorCode, FinalSize}},
    #state{quic_conn = QuicConn} = State
) ->
    handle_peer_reset(StreamId, ErrorCode, FinalSize, State);
live_event(
    info,
    {quic, QuicConn, {stop_sending, StreamId, ErrorCode}},
    #state{quic_conn = QuicConn} = State
) ->
    {keep_state, handle_peer_stop_sending(StreamId, ErrorCode, State)};
live_event(
    info,
    {quic, QuicConn, {datagram, Data}},
    #state{quic_conn = QuicConn} = State
) ->
    case deliver_h3_datagram(Data, State) of
        {action, Action} -> Action;
        {ok, State1} -> {keep_state, State1}
    end;
live_event({call, From}, {send_h3_datagram, StreamId, Data}, State) ->
    {keep_state, State, [{reply, From, h3_send_datagram(StreamId, Data, State)}]};
live_event({call, From}, h3_datagrams_enabled, State) ->
    {keep_state, State, [{reply, From, h3_datagrams_live(State)}]};
live_event(
    {call, From},
    {h3_max_datagram_size, StreamId},
    #state{quic_conn = QuicConn} = State
) ->
    Reply =
        case h3_datagrams_live(State) of
            false ->
                0;
            true ->
                case quic:datagram_max_size(QuicConn) of
                    Max when is_integer(Max) ->
                        max(0, Max - byte_size(quic_varint:encode(StreamId bsr 2)));
                    {error, _} ->
                        0
                end
        end,
    {keep_state, State, [{reply, From, Reply}]};
live_event(info, {quic, QC, {streams_available, Dir}}, #state{quic_conn = QC} = State) ->
    tell_streams_available(Dir, State);
live_event({call, From}, {open_uni_stream, StreamType}, State) ->
    case do_open_uni_stream(StreamType, State) of
        {ok, StreamId, State1} ->
            {keep_state, State1, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, want_streams(uni, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {open_bidi_stream, SignalType, Flow}, State) ->
    case do_open_bidi_stream(SignalType, Flow, State) of
        {ok, StreamId, State1} ->
            {keep_state, State1, [{reply, From, {ok, StreamId}}]};
        {error, stream_limit} ->
            {keep_state, want_streams(bidi, State), [{reply, From, {error, stream_limit}}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {send_response, StreamId, Status, Headers}, State) ->
    case do_send_response(StreamId, Status, Headers, State) of
        {ok, State1} ->
            {keep_state, watch_answered(StreamId, From, State1), [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]};
        {error, Reason, State1} ->
            {keep_state, State1, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {send_data, StreamId, Data, Fin}, State) ->
    write_reply(From, StreamId, do_send_data(StreamId, Data, Fin, State), State);
live_event({call, From}, {respond, StreamId, Status, Headers, Body}, State) ->
    write_reply(From, StreamId, do_respond(StreamId, Status, Headers, Body, State), State);
live_event({call, From}, {send_trailers, StreamId, Trailers}, State) ->
    write_reply(From, StreamId, do_send_trailers(StreamId, Trailers, State), State);
live_event({call, From}, get_settings, #state{local_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
live_event({call, From}, get_peer_settings, #state{peer_settings = Settings}) ->
    {keep_state_and_data, [{reply, From, Settings}]};
live_event({call, From}, get_quic_conn, #state{quic_conn = QuicConn}) ->
    {keep_state_and_data, [{reply, From, QuicConn}]};
%% Server Push API
live_event(
    {call, From}, {push, _RequestStreamId, _Headers}, #state{role = server, peer_goaway_id = Id}
) when Id =/= undefined ->
    %% RFC 9114 Section 5.2: a client's GOAWAY names the first push ID it
    %% will not accept, and every push allocated from here on is at or
    %% beyond it.
    {keep_state_and_data, [{reply, From, {error, goaway_received}}]};
live_event({call, From}, {push, RequestStreamId, Headers}, #state{role = server} = State) ->
    case do_push(RequestStreamId, Headers, State) of
        {ok, PushId, State1} ->
            {keep_state, State1, [{reply, From, {ok, PushId}}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]};
        {error, Reason, State1} ->
            {keep_state, State1, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {push, _RequestStreamId, _Headers}, #state{role = client}) ->
    {keep_state_and_data, [{reply, From, {error, client_cannot_push}}]};
live_event(
    {call, From}, {send_push_response, PushId, Status, Headers}, #state{role = server} = State
) ->
    case do_send_push_response(PushId, Status, Headers, State) of
        {ok, State1} ->
            {keep_state, State1, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]};
        {error, Reason, State1} ->
            {keep_state, State1, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {send_push_response, _PushId, _Status, _Headers}, #state{role = client}) ->
    {keep_state_and_data, [{reply, From, {error, client_cannot_push}}]};
live_event({call, From}, {send_push_data, PushId, Data, Fin}, #state{role = server} = State) ->
    case do_send_push_data(PushId, Data, Fin, State) of
        {ok, State1} ->
            {keep_state, State1, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {send_push_data, _PushId, _Data, _Fin}, #state{role = client}) ->
    {keep_state_and_data, [{reply, From, {error, client_cannot_push}}]};
%% Client Push API
live_event({call, From}, {set_max_push_id, MaxPushId}, #state{role = client} = State) ->
    case do_set_max_push_id(MaxPushId, State) of
        {ok, State1} ->
            {keep_state, State1, [{reply, From, ok}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]}
    end;
live_event({call, From}, {set_max_push_id, _MaxPushId}, #state{role = server}) ->
    {keep_state_and_data, [{reply, From, {error, server_cannot_set_max_push_id}}]};
%% Per-stream handler registration and receive credit
live_event({call, From}, Call, State) when ?STREAM_CALL(Call) ->
    stream_call(From, Call, State);
live_event(
    {call, From},
    early_data_accepted,
    #state{quic_conn = QC} = _State
) ->
    {keep_state_and_data, [{reply, From, quic:early_data_accepted(QC)}]};
live_event({call, From}, _Call, _State) ->
    %% A caller must never wait out gen_statem:call/2 on a dropped request.
    {keep_state_and_data, [{reply, From, {error, unknown_call}}]};
live_event(cast, {cancel_push, PushId}, #state{role = client} = State) ->
    State1 = do_cancel_push(PushId, stop_push_stream(PushId, State)),
    {keep_state, State1};
live_event(cast, {cancel_push, _PushId}, #state{role = server}) ->
    %% Server can't cancel push as client would
    keep_state_and_data;
live_event(cast, {cancel_stream, StreamId, ErrorCode}, State) ->
    State1 = do_cancel_stream(StreamId, ErrorCode, State),
    {keep_state, State1};
live_event(cast, close, State) ->
    close_with(normal, State);
live_event(cast, {close, ErrorCode}, State) ->
    close_with_code(ErrorCode, State);
live_event(info, {quic, QC, send_ready}, #state{quic_conn = QC} = State) ->
    {keep_state, tell_send_ready(State)};
%% Asked for by maybe_close_if_drained/1.
live_event(info, {quic, QC, fins_acked}, #state{quic_conn = QC, streams = Streams} = State) when
    map_size(Streams) =:= 0
->
    close_with(normal, State);
live_event(info, {quic, QC, {peer_address_changed, Old, New}}, #state{quic_conn = QC} = State) ->
    tell_peer_address(Old, New, State);
live_event({timeout, peer_address}, retry, State) ->
    retry_peer_address(State);
live_event(info, {quic, QC, {closed, Reason}}, #state{quic_conn = QC} = State) ->
    %% The owner hears a peer's error code, not the `normal' the QUIC
    %% process exits with after draining. A clean close stays `normal'.
    handle_quic_failed(live_close_reason(Reason), State);
live_event(info, {'DOWN', Ref, process, _, _}, #state{owner_monitor = Ref} = State) ->
    close_with(owner_down, State);
live_event(info, {'DOWN', Ref, process, _, Reason}, #state{quic_ref = Ref} = State) ->
    handle_quic_down(Reason, State);
live_event(info, {'DOWN', Ref, process, _Pid, _Reason}, State) ->
    handler_down(Ref, State);
live_event(
    info,
    {quic, QC, {session_ticket, T}},
    #state{quic_conn = QC} = State
) ->
    ok = forward_session_ticket(T, State),
    keep_state_and_data;
live_event(
    info,
    {quic, QC, {early_data_rejected, StreamIds}},
    #state{quic_conn = QC} = State
) ->
    {keep_state, forward_early_data_rejected(StreamIds, State)};
live_event(_EventType, _Event, _State) ->
    keep_state_and_data.

%%====================================================================
%% State: closing
%%====================================================================

closing(enter, _OldState, #state{quic_conn = QuicConn, owner = Owner, close_reason = Reason}) ->
    quic:safe_close(QuicConn),
    Owner ! {quic_h3, self(), {closed, Reason}},
    {stop, normal};
closing(
    info,
    {quic, QC, {session_ticket, T}},
    #state{quic_conn = QC} = State
) ->
    ok = forward_session_ticket(T, State),
    keep_state_and_data;
closing(
    info,
    {quic, QC, {early_data_rejected, StreamIds}},
    #state{quic_conn = QC} = State
) ->
    {keep_state, forward_early_data_rejected(StreamIds, State)};
closing(
    {call, From},
    early_data_accepted,
    #state{quic_conn = QC} = _State
) ->
    {keep_state_and_data, [{reply, From, quic:early_data_accepted(QC)}]};
closing({call, From}, Call, State) when ?STREAM_CALL(Call) ->
    stream_call(From, Call, State);
closing(_EventType, _Event, _State) ->
    keep_state_and_data.

%%====================================================================
%% Internal: QUIC connection DOWN
%%====================================================================

%% The QUIC connection closed (bad certificate, TLS alert, peer close, idle
%% timeout). Pass the reason to the owner: before HTTP/3 is up a caller in
%% `quic_h3:wait_connected/2' fails with it instead of timing out, and
%% after it the owner learns the peer's error code.
handle_quic_failed(Reason, #state{owner = Owner} = State) ->
    Owner ! {quic_h3, self(), {closed, Reason}},
    {stop, normal, stop_request_handlers(State)}.

%% A peer closing with no error is a normal close.
live_close_reason({peer_closed, application, Code, _}) when
    Code =:= ?H3_NO_ERROR; Code =:= 0
->
    normal;
live_close_reason(Reason) ->
    Reason.

%% A cleanly closed QUIC connection must not crash the H3 process:
%% only an abnormal QUIC exit is propagated as {quic_closed, Reason}.
handle_quic_down(Reason, #state{owner = Owner} = State0) ->
    Owner ! {quic_h3, self(), {closed, Reason}},
    State = stop_request_handlers(State0),
    case Reason of
        normal -> {stop, normal, State};
        shutdown -> {stop, normal, State};
        {shutdown, _} -> {stop, normal, State};
        noproc -> {stop, normal, State};
        _ -> {stop, {quic_closed, Reason}, State}
    end.

%%====================================================================
%% Internal: Critical Streams
%%====================================================================

start_critical_streams(State) ->
    case open_critical_streams(State) of
        {ok, State1} ->
            case send_settings(State1) of
                {ok, _} = Ok -> Ok;
                {error, Reason} -> {error, Reason, State1}
            end;
        Error ->
            Error
    end.

%% Those not open yet: a rejection of 0-RTT takes the ones it was sent on.
open_critical_streams(State) ->
    lists:foldl(fun open_critical_stream/2, {ok, State}, [
        {control, #state.local_control_stream},
        {qpack_encoder, #state.local_encoder_stream},
        {qpack_decoder, #state.local_decoder_stream}
    ]).

%% A unidirectional stream that starts with its type (RFC 9114 Section 6.2).
open_critical_stream({Type, Field}, {ok, #state{quic_conn = QuicConn} = State0}) when
    element(Field, State0) =:= undefined
->
    case quic:open_unidirectional_stream(QuicConn) of
        {ok, StreamId} ->
            State = take_early_data_rejection(State0),
            TypeBin = quic_h3_frame:encode_stream_type(Type),
            case quic:send_data(QuicConn, StreamId, TypeBin, false) of
                ok -> {ok, setelement(Field, State, StreamId)};
                {error, Reason} -> {error, Reason, State}
            end;
        {error, Reason} ->
            {error, Reason, State0}
    end;
open_critical_stream(_Stream, Result) ->
    Result.

%% A stream opened after a rejection can have the ID of one it took. The
%% rejection is then in the mailbox, and has to be read before the ID is
%% used.
take_early_data_rejection(#state{quic_conn = QuicConn} = State) ->
    receive
        {quic, QuicConn, {early_data_rejected, StreamIds}} ->
            forward_early_data_rejected(StreamIds, State)
    after 0 -> State
    end.

%% Streams cannot be opened on a connection that closed under us; its
%% close is already in the mailbox and is reported like any other.
critical_streams_failed(Reason, #state{quic_conn = QC, quic_ref = Ref} = State) ->
    receive
        {quic, QC, {closed, Closed}} -> handle_quic_failed(Closed, State);
        {'DOWN', Ref, process, _, Down} -> handle_quic_down(Down, State)
    after 0 ->
        {stop, {error, Reason}}
    end.

send_settings(#state{local_control_stream = undefined} = State) ->
    %% Rejected with the 0-RTT it was sent in, and not open again yet.
    {ok, State};
send_settings(
    #state{
        quic_conn = QuicConn,
        local_control_stream = ControlStream,
        local_settings = Settings0,
        h3_datagram_enabled = H3DatagramEnabled
    } = State
) ->
    %% RFC 9297 §2.1: advertise SETTINGS_H3_DATAGRAM only when the
    %% caller opted in AND the underlying QUIC connection actually
    %% negotiated a non-zero max_datagram_frame_size. Advertising the
    %% setting without QUIC datagrams is an H3_SETTINGS_ERROR per spec.
    Settings =
        case
            H3DatagramEnabled andalso
                peer_supports_datagrams(quic:get_peer_transport_params(QuicConn))
        of
            true -> Settings0#{h3_datagram => 1};
            false -> Settings0
        end,
    SettingsFrame = quic_h3_frame:encode_settings(Settings),
    case quic:send_data(QuicConn, ControlStream, SettingsFrame, false) of
        ok ->
            {ok, State#state{settings_sent = true}};
        {error, Reason} ->
            {error, Reason}
    end.

%%====================================================================
%% Internal: Stream Handling
%%====================================================================

stream_opened(StreamId, #state{unread_streams = Unread} = State) when
    StreamId band 2 =:= 0
->
    State#state{unread_streams = Unread#{StreamId => open}};
stream_opened(_StreamId, State) ->
    State.

%% The stream is a request or claimed from here on. Returns the code of a
%% STOP_SENDING that came before.
take_unread(StreamId, #state{unread_streams = Unread} = State) ->
    case maps:take(StreamId, Unread) of
        {{stopped, Code}, Rest} -> {Code, State#state{unread_streams = Rest}};
        {open, Rest} -> {undefined, State#state{unread_streams = Rest}};
        error -> {undefined, State}
    end.

%% QUIC holds a peer's stream until its reader is known (hold_peer_streams/1).
new_request_stream(StreamId, State) ->
    Flow =
        case ?IS_PEER_STREAM(StreamId, State) of
            true -> held;
            false -> auto
        end,
    #h3_stream{id = StreamId, type = request, state = open, flow = Flow}.

handle_stream_data(StreamId, Data, Fin, #state{held_streams = Held} = State) when
    is_map_key(StreamId, Held)
->
    hold_stream_data(StreamId, Data, Fin, State);
handle_stream_data(StreamId, Data, true, State) when (StreamId band 2) =/= 0 ->
    case dispatch_stream_data(StreamId, Data, true, State) of
        %% A held stream ends when what is held is replayed.
        {ok, #state{held_streams = Held} = State1} when is_map_key(StreamId, Held) -> {ok, State1};
        {ok, State1} -> end_uni_stream(StreamId, State1);
        {transition, _Next, State1} -> end_uni_stream(StreamId, State1);
        Other -> Other
    end;
handle_stream_data(StreamId, Data, Fin, State) ->
    dispatch_stream_data(StreamId, Data, Fin, State).

%% RFC 9114 Section 6.2.1, RFC 9204 Section 4.2: the control and QPACK
%% streams are never closed, by a FIN no more than by a reset.
end_uni_stream(StreamId, State) ->
    case is_critical_stream(StreamId, State) of
        {true, Type} ->
            {error,
                {connection_error, ?H3_CLOSED_CRITICAL_STREAM,
                    iolist_to_binary(io_lib:format("~p stream closed", [Type]))},
                State};
        false ->
            {ok, forget_uni_stream(StreamId, State)}
    end.

%% A unidirectional stream the peer has ended: nothing else arrives on it,
%% and no reset will come to clear what was kept to route its bytes.
forget_uni_stream(StreamId, State) ->
    State#state{
        uni_stream_buffers = maps:remove(StreamId, State#state.uni_stream_buffers),
        discarded_uni_streams = sets:del_element(StreamId, State#state.discarded_uni_streams),
        claimed_uni_streams = maps:remove(StreamId, State#state.claimed_uni_streams)
    }.

dispatch_stream_data(StreamId, Data, Fin, State) ->
    case classify_stream(StreamId, State) of
        {uni, discarded} ->
            %% RFC 9114 §6.2.3: unknown uni-stream bytes are ignored.
            _ = Data,
            _ = Fin,
            {ok, State};
        {uni, {claimed, _Type}} ->
            forward_claimed_uni_data(StreamId, Data, Fin, State),
            {ok, State};
        {uni, pending} ->
            handle_uni_stream_type(StreamId, Data, Fin, State);
        {uni, push_pending} ->
            %% Push stream waiting for push ID parsing
            handle_push_stream_id(StreamId, Data, Fin, State);
        {uni, {push, PushId}} ->
            %% Active push stream - process frames
            handle_push_stream_data(StreamId, PushId, Data, Fin, State);
        {uni, control} ->
            %% Control stream may trigger state transition (GOAWAY)
            handle_control_stream_data(StreamId, Data, State);
        {uni, qpack_encoder} ->
            handle_encoder_stream_data(Data, State);
        {uni, qpack_decoder} ->
            handle_decoder_stream_data(Data, State);
        {bidi, pending_type} when ?HOLDING_STREAMS(State) ->
            hold_stream_data(StreamId, Data, Fin, State);
        {bidi, pending_type} ->
            handle_bidi_stream_type(StreamId, Data, Fin, State);
        {bidi, {claimed, _Type}} ->
            {ok, forward_claimed_bidi_data(StreamId, Data, Fin, State)};
        {bidi, request} ->
            handle_request_stream_data(StreamId, Data, Fin, State);
        unknown ->
            %% New unidirectional stream
            handle_uni_stream_type(StreamId, Data, Fin, State)
    end.

classify_stream(StreamId, #state{peer_control_stream = StreamId}) ->
    {uni, control};
classify_stream(StreamId, #state{peer_encoder_stream = StreamId}) ->
    {uni, qpack_encoder};
classify_stream(StreamId, #state{peer_decoder_stream = StreamId}) ->
    {uni, qpack_decoder};
classify_stream(StreamId, #state{uni_stream_buffers = Buffers, received_pushes = Received} = State) ->
    case classify_by_extension_tables(StreamId, State) of
        {ok, Classification} -> Classification;
        error -> classify_fresh_uni_stream(StreamId, Buffers, Received, State)
    end.

%% Walk the extension bookkeeping (discarded / claimed uni / claimed
%% bidi / pending bidi) once, keeping classify_stream/2 flat so elvis's
%% no_deep_nesting rule stays happy.
classify_by_extension_tables(StreamId, State) ->
    case sets:is_element(StreamId, State#state.discarded_uni_streams) of
        true ->
            {ok, {uni, discarded}};
        false ->
            classify_by_claim_tables(StreamId, State)
    end.

classify_by_claim_tables(StreamId, State) ->
    case maps:find(StreamId, State#state.claimed_uni_streams) of
        {ok, Type} ->
            {ok, {uni, {claimed, Type}}};
        error ->
            case maps:find(StreamId, State#state.claimed_bidi_streams) of
                {ok, BType} -> {ok, {bidi, {claimed, BType}}};
                error -> classify_pending_bidi(StreamId, State)
            end
    end.

classify_pending_bidi(StreamId, State) ->
    case maps:is_key(StreamId, State#state.bidi_type_buffers) of
        true -> {ok, {bidi, pending_type}};
        false -> error
    end.

classify_fresh_uni_stream(StreamId, Buffers, Received, State) ->
    case maps:is_key(StreamId, Buffers) of
        true ->
            %% Check if this is a push stream pending push ID parsing
            case maps:get(StreamId, Buffers) of
                {push_pending, _} -> {uni, push_pending};
                _ -> {uni, pending}
            end;
        false ->
            %% Check if this is an active push stream (client-side)
            case find_push_by_stream_id(StreamId, Received) of
                {ok, PushId} -> {uni, {push, PushId}};
                error -> classify_stream_type(StreamId, State)
            end
    end.

%% Helper to classify stream by ID pattern. For peer-initiated bidi
%% streams with a stream_type_handler configured, return
%% {bidi, pending_type} so the dispatcher lets handle_bidi_stream_type/4
%% peek the first varint and consult the handler (claim vs. ignore).
%% Without a handler the stream goes straight to the HTTP/3 request path,
%% except that an owner reading the bodies waits for SETTINGS with the whole
%% stream, so that no body reaches it before its request.
classify_stream_type(StreamId, #state{streams = Streams} = State) ->
    %% Check if it's a bidirectional stream (bit 1 = 0 for bidi). Only a
    %% new stream the peer opened can start with a stream-type signal
    %% (WebTransport draft-17 Section 4.3); a known or locally opened one
    %% is a request stream.
    case StreamId band 2 of
        0 when not is_map_key(StreamId, Streams), ?IS_PEER_STREAM(StreamId, State) ->
            {bidi, new_peer_bidi(State)};
        0 ->
            {bidi, request};
        2 ->
            unknown
    end.

new_peer_bidi(#state{stream_type_handler = Handler}) when Handler =/= undefined ->
    pending_type;
new_peer_bidi(#state{owner_reads = true} = State) when ?HOLDING_STREAMS(State) ->
    pending_type;
new_peer_bidi(_State) ->
    request.

%% Find push ID by stream ID in received_pushes map (values are #h3_stream{}).
find_push_by_stream_id(StreamId, Received) ->
    maps:fold(
        fun
            (PushId, #h3_stream{id = SId}, _Acc) when SId =:= StreamId ->
                {ok, PushId};
            (_, _, Acc) ->
                Acc
        end,
        error,
        Received
    ).

handle_uni_stream_type(StreamId, Data, Fin, #state{uni_stream_buffers = Buffers} = State) ->
    Buffer = maps:get(StreamId, Buffers, <<>>),
    Combined = <<Buffer/binary, Data/binary>>,
    case quic_h3_frame:decode_stream_type(Combined) of
        {ok, {unknown, _}, _Rest} when
            ?HOLDING_STREAMS(State), State#state.stream_type_handler =/= undefined
        ->
            State1 = State#state{uni_stream_buffers = maps:remove(StreamId, Buffers)},
            hold_stream_data(StreamId, Combined, Fin, State1);
        {ok, Type, Rest} ->
            State1 = State#state{uni_stream_buffers = maps:remove(StreamId, Buffers)},
            case assign_uni_stream(StreamId, Type, State1) of
                {ok, State2} ->
                    TypeLen = byte_size(Combined) - byte_size(Rest),
                    dispatch_remaining_uni_data(StreamId, Type, TypeLen, Rest, Fin, State2);
                {error, Reason} ->
                    {error, Reason, State1}
            end;
        {more, _} ->
            {ok, State#state{uni_stream_buffers = Buffers#{StreamId => Combined}}}
    end.

%% After classifying a uni stream, either hand off to an extension
%% handler (when one claims the type), discard the rest (unknown types
%% with no handler, RFC 9114 §6.2.3), or re-enter stream dispatch so
%% known types process their payload. Fin propagates so a single
%% STREAM frame carrying type-varint + payload + FIN surfaces as one
%% {stream_type_data, uni, _, _, true} event.
%% QUIC holds the stream until its type is known (hold_peer_streams/1); a
%% claim sets its credit, any other stream is released to `auto'.
dispatch_remaining_uni_data(StreamId, {unknown, Type}, TypeLen, Rest, Fin, State) ->
    case consult_stream_type_handler(uni, StreamId, Type, State) of
        {claim, Flow} ->
            State1 = claim_uni_stream(StreamId, Type, {Flow, TypeLen}, State),
            forward_claimed_uni_data(StreamId, Rest, Fin, State1),
            {ok, State1};
        ignore ->
            release_uni_stream(StreamId, State),
            {ok, State#state{
                discarded_uni_streams = sets:add_element(
                    StreamId, State#state.discarded_uni_streams
                )
            }}
    end;
dispatch_remaining_uni_data(StreamId, _Type, _TypeLen, <<>>, Fin, State) ->
    _ = Fin,
    release_uni_stream(StreamId, State),
    {ok, State};
dispatch_remaining_uni_data(StreamId, _Type, _TypeLen, Rest, Fin, State) ->
    release_uni_stream(StreamId, State),
    handle_stream_data(StreamId, Rest, Fin, State).

release_uni_stream(StreamId, #state{quic_conn = QuicConn}) ->
    quic_connection:set_stream_flow_control(QuicConn, StreamId, auto).

consult_stream_type_handler(_Direction, _StreamId, _Type, #state{
    stream_type_handler = undefined
}) ->
    ignore;
consult_stream_type_handler(Direction, StreamId, Type, #state{
    stream_type_handler = Fun
}) ->
    case Fun(Direction, StreamId, Type) of
        claim -> {claim, auto};
        {claim, #{} = Opts} -> claim_flow(maps:get(flow_control, Opts, auto));
        _ -> ignore
    end.

claim_flow(Flow) when Flow =:= auto; Flow =:= manual -> {claim, Flow};
claim_flow(_Flow) -> ignore.

%% The receive credit of a claimed stream, set before any of its data is
%% forwarded. A manual one earns credit for the stream type here and for
%% the payload as the owner consumes it.
claimed_flow({auto, _TypeLen}) -> auto;
claimed_flow({manual, TypeLen}) -> {manual, TypeLen}.

claim_uni_stream(StreamId, Type, Credit, #state{owner = Owner} = State) ->
    quic_connection:set_stream_flow_control(
        State#state.quic_conn, StreamId, claimed_flow(Credit)
    ),
    Owner ! {quic_h3, self(), {stream_type_open, uni, StreamId, Type}},
    State#state{
        claimed_uni_streams = maps:put(StreamId, Type, State#state.claimed_uni_streams)
    }.

forward_claimed_uni_data(_StreamId, <<>>, false, _State) ->
    ok;
forward_claimed_uni_data(StreamId, Data, Fin, #state{owner = Owner}) ->
    Owner ! {quic_h3, self(), {stream_type_data, uni, StreamId, Data, Fin}},
    ok.

%% First bytes of a peer-initiated bidi stream arrive here when a
%% stream_type_handler is set. Buffer until a full varint is available,
%% then consult the handler. On `claim' record the stream and forward
%% the remainder + any future bytes to the owner. On `ignore' create
%% the HTTP/3 request stream lazily and re-feed every buffered byte
%% (including the already-decoded varint) so HTTP/3 parsing sees a
%% brand-new stream.
handle_bidi_stream_type(StreamId, Data, Fin, State) ->
    Buffers = State#state.bidi_type_buffers,
    Buffer = maps:get(StreamId, Buffers, <<>>),
    Combined = <<Buffer/binary, Data/binary>>,
    case quic_h3_frame:decode_stream_type(Combined) of
        {more, _} when Fin, State#state.role =:= server ->
            fall_back_to_request_stream(StreamId, Combined, Fin, State);
        {more, _} when Fin ->
            %% Ended here as well, or the server never gets the stream back.
            _ = quic:reset_stream(State#state.quic_conn, StreamId, ?H3_STREAM_CREATION_ERROR),
            {_Stopped, State1} = take_unread(StreamId, State),
            {ok, State1#state{bidi_type_buffers = maps:remove(StreamId, Buffers)}};
        {more, _} ->
            {ok, State#state{bidi_type_buffers = Buffers#{StreamId => Combined}}};
        {ok, Decoded, Rest} ->
            VarintType = stream_type_varint(Decoded),
            case consult_stream_type_handler(bidi, StreamId, VarintType, State) of
                {claim, Flow} ->
                    TypeLen = byte_size(Combined) - byte_size(Rest),
                    State1 = claim_bidi_stream(StreamId, VarintType, {Flow, TypeLen}, State),
                    {ok, forward_claimed_bidi_data(StreamId, Rest, Fin, State1)};
                ignore ->
                    fall_back_to_request_stream(StreamId, Combined, Fin, State)
            end
    end.

%% decode_stream_type surfaces known codepoints as atoms (control,
%% qpack_encoder, ...) so convert them back to the numeric value the
%% handler contract expects.
stream_type_varint(control) -> ?H3_STREAM_CONTROL;
stream_type_varint(push) -> ?H3_STREAM_PUSH;
stream_type_varint(qpack_encoder) -> ?H3_STREAM_QPACK_ENCODER;
stream_type_varint(qpack_decoder) -> ?H3_STREAM_QPACK_DECODER;
stream_type_varint({unknown, V}) -> V.

claim_bidi_stream(StreamId, Type, Credit, #state{owner = Owner} = State0) ->
    {Stopped, State} = take_unread(StreamId, State0),
    quic_connection:set_stream_flow_control(
        State#state.quic_conn, StreamId, claimed_flow(Credit)
    ),
    Owner ! {quic_h3, self(), {stream_type_open, bidi, StreamId, Type}},
    Stopped =:= undefined orelse
        (Owner ! {quic_h3, self(), {stream_type_stop_sending, bidi, StreamId, Stopped}}),
    State#state{
        bidi_type_buffers = maps:remove(StreamId, State#state.bidi_type_buffers),
        claimed_bidi_streams = maps:put(
            StreamId, Type, State#state.claimed_bidi_streams
        )
    }.

%% Local-open counterpart of claim_bidi_stream/4. Opens a client-initiated
%% bidi stream on the underlying QUIC connection and, when SignalType is
%% set, pre-claims it so inbound bytes bypass the H3 request parser and
%% land as {stream_type_data, bidi, ...} owner messages.
do_open_bidi_stream(SignalType, Flow, #state{quic_conn = QuicConn} = State) ->
    case quic:open_stream(QuicConn) of
        {ok, StreamId} ->
            %% Before the peer can learn of the stream, so nothing it sends
            %% is credited by delivery.
            ok =
                case Flow of
                    manual ->
                        quic_connection:set_stream_flow_control(QuicConn, StreamId, {manual, 0});
                    auto ->
                        ok
                end,
            {ok, StreamId, pre_claim_bidi_stream(StreamId, SignalType, State)};
        {error, _} = Err ->
            Err
    end.

%% Option notify_streams_available: an owner open refused with stream_limit
%% is remembered...
want_streams(Kind, #state{notify_streams = true, streams_wanted = Wanted} = State) ->
    State#state{streams_wanted = lists:usort([Kind | Wanted])};
want_streams(_Kind, State) ->
    State.

%% ...and the QUIC notice for its direction is passed on, once. A request
%% cannot open after GOAWAY, so it is only told before one; streams the
%% owner opens itself (open_bidi_stream/2, open_uni_stream/2) still can, as
%% a WebTransport session drains. This module's own uni streams are never
%% owner opens, so a notice they caused is not passed on.
tell_streams_available(bidi, #state{streams_wanted = Wanted} = State) ->
    Told =
        lists:member(bidi, Wanted) orelse
            (lists:member(request, Wanted) andalso not after_goaway(State)),
    notify_wanted(bidi, Told, Wanted -- [bidi, request], State);
tell_streams_available(uni, #state{streams_wanted = Wanted} = State) ->
    notify_wanted(uni, lists:member(uni, Wanted), Wanted -- [uni], State).

notify_wanted(Dir, true, Left, #state{owner = Owner} = State) ->
    Owner ! {quic_h3, self(), {streams_available, Dir}},
    {keep_state, State#state{streams_wanted = Left}};
notify_wanted(_Dir, false, Left, State) ->
    {keep_state, State#state{streams_wanted = Left}}.

after_goaway(#state{goaway_id = undefined, peer_goaway_id = undefined}) -> false;
after_goaway(_State) -> true.

%% Open a uni stream, write its type and claim it, so the owner hears of
%% the peer's STOP_SENDING on it as on a stream the peer opened.
do_open_uni_stream(StreamType, #state{quic_conn = QuicConn, owner = Owner} = State) ->
    case quic:open_unidirectional_stream(QuicConn) of
        {ok, StreamId} ->
            case quic:send_data(QuicConn, StreamId, quic_varint:encode(StreamType), false) of
                ok ->
                    Owner ! {quic_h3, self(), {stream_type_open, uni, StreamId, StreamType}},
                    {ok, StreamId,
                        claim_ending(StreamId, State#state{
                            claimed_uni_streams = maps:put(
                                StreamId, StreamType, State#state.claimed_uni_streams
                            )
                        })};
                {error, _} = Err ->
                    Err
            end;
        {error, _} = Err ->
            Err
    end.

%% Pure half of do_open_bidi_stream/3: given a freshly opened StreamId,
%% record the claim (if any) and notify the owner.
pre_claim_bidi_stream(_StreamId, undefined, State) ->
    State;
pre_claim_bidi_stream(StreamId, Type, #state{owner = Owner} = State) when
    is_integer(Type), Type >= 0
->
    Owner ! {quic_h3, self(), {stream_type_open, bidi, StreamId, Type}},
    State#state{
        claimed_bidi_streams = maps:put(
            StreamId, Type, State#state.claimed_bidi_streams
        )
    }.

forward_claimed_bidi_data(_StreamId, <<>>, false, State) ->
    State;
forward_claimed_bidi_data(StreamId, Data, Fin, #state{owner = Owner} = State) ->
    Owner ! {quic_h3, self(), {stream_type_data, bidi, StreamId, Data, Fin}},
    case Fin of
        true -> claim_ending(StreamId, State);
        false -> State
    end.

%% The peer has ended its half of a claimed stream, or has none. The claim
%% routes a STOP_SENDING and consume/3 until QUIC has dropped the stream,
%% which it does not report.
claim_ending(StreamId, #state{ending_claims = Ending, sweep_claims_at = Limit} = State) ->
    Ending1 = Ending#{StreamId => true},
    State1 = State#state{ending_claims = Ending1},
    case map_size(Ending1) >= Limit of
        true -> sweep_claims(State1);
        false -> State1
    end.

%% Asking again only once the number left has doubled keeps this to a few
%% calls per stream. The claims go when the message comes back, after what
%% QUIC sent about the streams before it answered.
sweep_claims(#state{ending_claims = Ending, quic_conn = QuicConn} = State) ->
    Gone = [
        Id
     || Id <- maps:keys(Ending),
        quic_connection:consume(QuicConn, Id, 0) =:= {error, unknown_stream}
    ],
    self() ! {forget_claims, Gone},
    Left = maps:without(Gone, Ending),
    State#state{
        ending_claims = Left,
        sweep_claims_at = max(?SWEEP_CLAIMS_MIN, 2 * map_size(Left))
    }.

forget_claims(Gone, #state{claimed_uni_streams = Uni, claimed_bidi_streams = Bidi} = State) ->
    State#state{
        claimed_uni_streams = maps:without(Gone, Uni),
        claimed_bidi_streams = maps:without(Gone, Bidi)
    }.

%% Handler said `ignore' on the first varint. Promote the pending bidi
%% to a normal H3 request stream and replay every byte we'd buffered,
%% including the varint itself, so the request parser sees the raw
%% original stream.
fall_back_to_request_stream(StreamId, Combined, Fin, State) ->
    Buffers = State#state.bidi_type_buffers,
    handle_request_stream_data(StreamId, Combined, Fin, State#state{
        bidi_type_buffers = maps:remove(StreamId, Buffers)
    }).

%% Returns the direction a claimed stream was classified under, if any.
claimed_stream_direction(StreamId, #state{
    claimed_uni_streams = U, claimed_bidi_streams = B
}) ->
    case maps:is_key(StreamId, U) of
        true ->
            {ok, uni};
        false ->
            case maps:is_key(StreamId, B) of
                true -> {ok, bidi};
                false -> error
            end
    end.

assign_uni_stream(StreamId, control, #state{peer_control_stream = undefined} = State) ->
    {ok, State#state{peer_control_stream = StreamId}};
assign_uni_stream(_StreamId, control, _State) ->
    %% Duplicate control stream
    {error, {connection_error, ?H3_STREAM_CREATION_ERROR, <<"duplicate control stream">>}};
assign_uni_stream(StreamId, qpack_encoder, #state{peer_encoder_stream = undefined} = State) ->
    {ok, State#state{peer_encoder_stream = StreamId}};
assign_uni_stream(_StreamId, qpack_encoder, _State) ->
    {error, {connection_error, ?H3_STREAM_CREATION_ERROR, <<"duplicate encoder stream">>}};
assign_uni_stream(StreamId, qpack_decoder, #state{peer_decoder_stream = undefined} = State) ->
    {ok, State#state{peer_decoder_stream = StreamId}};
assign_uni_stream(_StreamId, qpack_decoder, _State) ->
    {error, {connection_error, ?H3_STREAM_CREATION_ERROR, <<"duplicate decoder stream">>}};
assign_uni_stream(_StreamId, push, #state{role = server}) ->
    %% RFC 9114 Section 4.6: only servers can initiate push streams
    {error, {connection_error, ?H3_STREAM_CREATION_ERROR, <<"server received push stream">>}};
assign_uni_stream(_StreamId, push, #state{role = client, local_max_push_id = undefined}) ->
    %% Client never sent MAX_PUSH_ID but server is pushing - protocol error
    %% RFC 9114 Section 4.6: server MUST NOT use push until MAX_PUSH_ID received
    {error, {connection_error, ?H3_ID_ERROR, <<"push without MAX_PUSH_ID">>}};
assign_uni_stream(StreamId, push, #state{role = client, uni_stream_buffers = Buffers} = State) ->
    %% Client receiving push stream - buffer for push ID parsing
    %% Push stream format: Type(0x01) already parsed, next is Push ID (varint)
    {ok, State#state{
        uni_stream_buffers = maps:put(StreamId, {push_pending, <<>>}, Buffers)
    }};
assign_uni_stream(_StreamId, {unknown, _Type}, State) ->
    %% Unknown stream types are ignored per RFC 9114
    {ok, State}.

handle_control_stream_data(StreamId, Data, #state{stream_buffers = Buffers} = State) ->
    Buffer = quic_h3_buffer:append(maps:get(StreamId, Buffers, <<>>), Data),
    case quic_h3_buffer:size(Buffer) < State#state.control_await of
        true -> keep_control_rest(StreamId, Buffer, ok, State, State);
        false -> read_control_stream(StreamId, quic_h3_buffer:to_binary(Buffer), State)
    end.

read_control_stream(StreamId, Combined, State) ->
    case process_control_frames(Combined, State) of
        {ok, Rest, State1} ->
            keep_control_rest(StreamId, Rest, ok, await_control(Rest, State1), State);
        {transition, NextState, Rest, State1} ->
            %% State transition requested (e.g., GOAWAY received)
            keep_control_rest(
                StreamId, Rest, {transition, NextState}, await_control(Rest, State1), State
            );
        {error, Reason} ->
            {error, Reason, State}
    end.

await_control(Rest, State) ->
    State#state{control_await = quic_h3_frame:frame_size(Rest)}.

%% A partial frame on the control stream is bounded like any other.
keep_control_rest(StreamId, Rest, Result, State1, State) ->
    case partial_frame_fits(StreamId, Rest, State1) of
        true ->
            State2 = State1#state{
                stream_buffers = (State1#state.stream_buffers)#{
                    StreamId => quic_h3_buffer:keep(Rest)
                }
            },
            case Result of
                ok -> {ok, State2};
                {transition, NextState} -> {transition, NextState, State2}
            end;
        false ->
            {error, {connection_error, ?H3_EXCESSIVE_LOAD, <<"partial control frame too large">>},
                State}
    end.

process_control_frames(Data, State) ->
    case quic_h3_frame:decode(Data) of
        {ok, Frame, Rest} ->
            case handle_control_frame(Frame, State) of
                {ok, State1} ->
                    process_control_frames(Rest, State1);
                {transition, NextState, State1} ->
                    %% Signal state transition (e.g., for GOAWAY)
                    {transition, NextState, Rest, State1};
                {error, Reason} ->
                    {error, Reason}
            end;
        %% RFC 9114 Section 7.2.4: duplicate settings use H3_SETTINGS_ERROR
        {error, {frame_error, settings, {duplicate_setting, _Key}}} ->
            {error, {connection_error, ?H3_SETTINGS_ERROR, <<"duplicate setting identifier">>}};
        %% RFC 9114 Section 7.2.4.1: HTTP/2 settings forbidden in HTTP/3
        {error, {frame_error, settings, {forbidden_setting, Id}}} ->
            {error,
                {connection_error, ?H3_SETTINGS_ERROR,
                    iolist_to_binary(io_lib:format("forbidden HTTP/2 setting: 0x~.16B", [Id]))}};
        %% RFC 9114 §7.2.8: HTTP/2 reserved frame types
        {error, {h2_reserved_frame, Type}} ->
            {error,
                {connection_error, ?H3_FRAME_UNEXPECTED,
                    iolist_to_binary(io_lib:format("reserved HTTP/2 frame type: 0x~.16B", [Type]))}};
        {error, {frame_error, FrameType, Reason}} ->
            %% Other frame errors use H3_FRAME_ERROR
            {error,
                {connection_error, ?H3_FRAME_ERROR,
                    iolist_to_binary(io_lib:format("malformed ~p: ~p", [FrameType, Reason]))}};
        {more, _} ->
            {ok, Data, State}
    end.

handle_control_frame({settings, Settings}, #state{settings_received = false} = State) ->
    %% First frame on control stream must be SETTINGS.
    %% apply_peer_settings/2 signals SETTINGS violations with
    %% throw({connection_error, ...}); gen_statem treats a throw from a state
    %% callback as its return value, so let it escape and it crashes the
    %% process with bad_return_from_state_function. Convert it to a returned
    %% error that flows through handle_connection_error/2 for a clean close.
    try apply_peer_settings(Settings, State) of
        State1 ->
            replay_held_streams(
                dispatch_deferred_requests(State1#state{
                    peer_settings = kept_peer_settings(Settings),
                    settings_received = true
                })
            )
    catch
        throw:{connection_error, _Code, _Reason} = Err ->
            {error, Err}
    end;
handle_control_frame({settings, _Settings}, #state{settings_received = true}) ->
    %% Duplicate SETTINGS frame
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"duplicate SETTINGS">>}};
handle_control_frame(_Frame, #state{settings_received = false}) ->
    %% SETTINGS must be first
    {error, {connection_error, ?H3_MISSING_SETTINGS, <<"expected SETTINGS">>}};
handle_control_frame({goaway, Id}, #state{role = Role} = State) ->
    %% RFC 9114 Section 7.2.6: GOAWAY identifier type depends on sender
    %%   server-to-client: client-initiated bidirectional stream ID (Id rem 4 =:= 0)
    %%   client-to-server: push ID (no modular constraint)
    case validate_goaway_id(Role, Id) of
        ok ->
            case State#state.peer_goaway_id of
                undefined ->
                    State1 = cleanup_blocked_streams_on_goaway(Id, State),
                    {transition, goaway_received, State1#state{peer_goaway_id = Id}};
                Old when Id > Old ->
                    %% RFC 9114 Section 5.2: GOAWAY ID MUST NOT increase
                    {error, {connection_error, ?H3_ID_ERROR, <<"GOAWAY ID increased">>}};
                _ ->
                    State1 = cleanup_blocked_streams_on_goaway(Id, State),
                    {ok, State1#state{peer_goaway_id = Id}}
            end;
        {error, Reason} ->
            {error, {connection_error, ?H3_ID_ERROR, Reason}}
    end;
%% Server receives MAX_PUSH_ID from client (RFC 9114 Section 7.2.7)
handle_control_frame({max_push_id, PushId}, #state{role = server, max_push_id = Old} = State) when
    Old =:= undefined; PushId >= Old
->
    %% Valid MAX_PUSH_ID - enables or extends push capability
    {ok, State#state{max_push_id = PushId}};
handle_control_frame({max_push_id, PushId}, #state{role = server, max_push_id = Old}) when
    PushId < Old
->
    %% MAX_PUSH_ID cannot decrease (RFC 9114 Section 7.2.7)
    {error, {connection_error, ?H3_ID_ERROR, <<"MAX_PUSH_ID decreased">>}};
handle_control_frame({max_push_id, _}, #state{role = client}) ->
    %% Server should never send MAX_PUSH_ID (RFC 9114 Section 7.2.7)
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"server sent MAX_PUSH_ID">>}};
%% Server receives CANCEL_PUSH from client (RFC 9114 Section 7.2.3)
handle_control_frame({cancel_push, PushId}, #state{role = server} = State) ->
    handle_cancel_push_server(PushId, State);
%% Client receives CANCEL_PUSH from server (server withdrawing promise)
handle_control_frame({cancel_push, PushId}, #state{role = client} = State) ->
    handle_cancel_push_client(PushId, State);
handle_control_frame({data, _}, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"DATA on control stream">>}};
handle_control_frame({headers, _}, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"HEADERS on control stream">>}};
handle_control_frame({push_promise, _, _}, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PUSH_PROMISE on control stream">>}};
handle_control_frame({unknown, ?H3_FRAME_WT_STREAM, _}, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"WT_STREAM on control stream">>}};
%% RFC 9218 Section 7.2: servers MUST NOT send PRIORITY_UPDATE.
handle_control_frame({unknown, Type, _}, #state{role = client}) when ?IS_PRIORITY_UPDATE(Type) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PRIORITY_UPDATE from server">>}};
handle_control_frame({unknown, Type, Payload}, State) ->
    %% Check for PRIORITY_UPDATE frames (RFC 9218)
    case Type of
        ?H3_FRAME_PRIORITY_UPDATE_REQUEST ->
            handle_priority_update_frame(Payload, State);
        ?H3_FRAME_PRIORITY_UPDATE_PUSH ->
            handle_priority_update_push_frame(Payload, State);
        _ ->
            %% Unknown frame types are ignored (reserved or otherwise)
            {ok, State}
    end.

handle_encoder_stream_data(Data, State) ->
    Buffer = quic_h3_buffer:append(State#state.encoder_buffer, Data),
    case quic_h3_buffer:size(Buffer) < State#state.encoder_await of
        true -> {ok, State#state{encoder_buffer = Buffer}};
        false -> read_encoder_stream(quic_h3_buffer:to_binary(Buffer), State)
    end.

read_encoder_stream(FullData, #state{qpack_decoder = Decoder} = State) ->
    case quic_qpack:process_encoder_instructions(FullData, Decoder) of
        {ok, Decoder1} ->
            %% All instructions processed - retry blocked streams
            State1 = State#state{
                qpack_decoder = Decoder1, encoder_buffer = <<>>, encoder_await = 0
            },
            retry_blocked_streams(send_insert_count_increment(State1));
        {incomplete, Rest, Decoder1} ->
            %% Partial instruction, buffer remaining data
            State1 = State#state{
                qpack_decoder = Decoder1,
                encoder_buffer = quic_h3_buffer:keep(Rest),
                encoder_await = quic_qpack:encoder_instruction_size(Rest)
            },
            %% Still retry blocked streams - some may have become unblocked
            retry_blocked_streams(send_insert_count_increment(State1));
        {error, Reason} ->
            %% RFC 9204 §6: errors decoding peer's encoder stream instructions
            %% are QPACK_ENCODER_STREAM_ERROR (0x201), not decompression-failed.
            {error, {connection_error, ?H3_QPACK_ENCODER_STREAM_ERROR, Reason}, State}
    end.

%% RFC 9204 Section 4.4.3: one Insert Count Increment per chunk of encoder stream data.
send_insert_count_increment(#state{local_decoder_stream = undefined} = State) ->
    State;
send_insert_count_increment(#state{qpack_decoder = Decoder} = State) ->
    case quic_qpack:take_insert_count_increment(Decoder) of
        {0, _} ->
            State;
        {Increment, Decoder1} ->
            Instruction = quic_qpack:encode_insert_count_increment(Increment),
            _ = quic:send_data(
                State#state.quic_conn, State#state.local_decoder_stream, Instruction, false
            ),
            State#state{qpack_decoder = Decoder1}
    end.

%% Retry blocked streams that may have become unblocked after encoder instructions
retry_blocked_streams(#state{blocked_streams = Blocked} = State) when map_size(Blocked) =:= 0 ->
    {ok, State};
retry_blocked_streams(
    #state{
        blocked_streams = Blocked,
        qpack_decoder = Decoder
    } = State
) ->
    InsertCount = quic_qpack:get_insert_count(Decoder),
    %% Find streams that can be unblocked (RIC <= InsertCount)
    {Ready, StillBlocked} = partition_blocked_streams(InsertCount, Blocked),
    State1 = State#state{blocked_streams = StillBlocked},
    %% Re-process each unblocked stream's headers
    case retry_blocked_streams_fold(maps:to_list(Ready), State1) of
        {ok, State2} ->
            {ok, State2};
        {error, Reason} ->
            {error, Reason, State1}
    end.

%% Partition blocked streams into ready and still-blocked
partition_blocked_streams(InsertCount, Blocked) ->
    maps:fold(
        fun(StreamId, {RIC, _, _} = Val, {ReadyAcc, BlockedAcc}) ->
            case RIC =< InsertCount of
                true -> {maps:put(StreamId, Val, ReadyAcc), BlockedAcc};
                false -> {ReadyAcc, maps:put(StreamId, Val, BlockedAcc)}
            end
        end,
        {#{}, #{}},
        Blocked
    ).

retry_blocked_streams_fold([], State) ->
    {ok, State};
retry_blocked_streams_fold([{StreamId, Entry} | Rest], State) when (StreamId band 2) =/= 0 ->
    %% A push stream; one cancelled since has no entry left to resume.
    case find_push_by_stream_id(StreamId, State#state.received_pushes) of
        {ok, PushId} ->
            case retry_blocked_push(StreamId, PushId, Entry, State) of
                {ok, State1} -> retry_blocked_streams_fold(Rest, State1);
                {error, Reason} -> {error, Reason}
            end;
        error ->
            retry_blocked_streams_fold(Rest, State)
    end;
retry_blocked_streams_fold([{StreamId, {_RIC, Section, Fin}} | Rest], State) ->
    %% Get stream record with proper defaults
    Stream = maps:get(StreamId, State#state.streams, new_request_stream(StreamId, State)),
    %% Fin is the stream's; it ends the field section only when nothing
    %% was held behind it, and never ends a PUSH_PROMISE.
    Held = maps:get(StreamId, State#state.stream_buffers, <<>>),
    {Frame, HeadersFin} =
        case Section of
            {push_promise, _, _} -> {Section, false};
            _ -> {{headers, Section}, Fin andalso Held =:= <<>>}
        end,
    case handle_request_frame(StreamId, Frame, HeadersFin, Stream, State) of
        {ok, Stream1, State1} when HeadersFin ->
            retry_blocked_streams_fold(Rest, store_stream(StreamId, Stream1, State1));
        {ok, Stream1, State1} ->
            case handle_request_stream_data(StreamId, Held, Fin, Stream1, State1) of
                {ok, State2} -> retry_blocked_streams_fold(Rest, State2);
                {error, Reason, _State} -> {error, Reason}
            end;
        {error, {stream_reset, SId, Code}} ->
            %% One stream's error leaves the others to be retried.
            {Closed, State1} = fail_request_stream(SId, Code, Fin, Stream, State),
            State2 = State1#state{stream_buffers = maps:remove(SId, State1#state.stream_buffers)},
            retry_blocked_streams_fold(Rest, store_stream(SId, Closed, State2));
        {error, Reason} ->
            %% Connection error - stop processing
            {error, Reason}
    end.

%% The field section a push stream waited for, then what was held behind it.
retry_blocked_push(StreamId, PushId, {_RIC, HeaderBlock, Fin}, State) ->
    Held = maps:get(StreamId, State#state.stream_buffers, <<>>),
    HeadersFin = Fin andalso Held =:= <<>>,
    case handle_push_frame(StreamId, PushId, {headers, HeaderBlock}, HeadersFin, State) of
        {ok, State1} when HeadersFin; not is_map_key(PushId, State1#state.received_pushes) ->
            {ok, State1};
        {ok, State1} ->
            case handle_push_stream_data(StreamId, PushId, <<>>, Fin, State1) of
                {ok, State2} -> {ok, State2};
                {error, Reason, _State} -> {error, Reason}
            end;
        {blocked, State1} ->
            {ok, State1};
        {error, Reason} ->
            {error, Reason}
    end.

handle_decoder_stream_data(
    Data,
    #state{
        decoder_buffer = Buffer,
        qpack_encoder = Encoder
    } = State
) ->
    FullData = <<Buffer/binary, Data/binary>>,
    case quic_qpack:process_decoder_instructions(FullData, Encoder) of
        {ok, Encoder1} ->
            {ok, State#state{qpack_encoder = Encoder1, decoder_buffer = <<>>}};
        {incomplete, Rest, Encoder1} ->
            %% Partial instruction, buffer remaining data
            {ok, State#state{qpack_encoder = Encoder1, decoder_buffer = quic_h3_buffer:keep(Rest)}};
        {error, Reason} ->
            {error, {connection_error, ?H3_QPACK_DECODER_STREAM_ERROR, Reason}, State}
    end.

%%====================================================================
%% Internal: Push Stream Handling (RFC 9114 Section 4.6)
%%====================================================================

%% Parse push ID from push stream header (client-side)
%% Push stream format after type byte: Push ID (varint) + frames
handle_push_stream_id(StreamId, Data, Fin, #state{uni_stream_buffers = Buffers} = State) ->
    {push_pending, Buffer} = maps:get(StreamId, Buffers),
    Combined = <<Buffer/binary, Data/binary>>,
    try quic_varint:decode(Combined) of
        {PushId, Rest} ->
            process_push_stream_id(StreamId, PushId, Rest, Fin, State)
    catch
        error:badarg ->
            %% Need more data for push ID (empty binary)
            {ok, State#state{
                uni_stream_buffers = maps:put(StreamId, {push_pending, Combined}, Buffers)
            }};
        error:{incomplete, _} ->
            %% Need more data for push ID
            {ok, State#state{
                uni_stream_buffers = maps:put(StreamId, {push_pending, Combined}, Buffers)
            }}
    end.

%% Process decoded push ID from push stream
process_push_stream_id(
    StreamId,
    PushId,
    Rest,
    Fin,
    #state{
        promised_pushes = Promised,
        received_pushes = Received,
        local_max_push_id = MaxPushId,
        local_cancelled_pushes = Cancelled,
        uni_stream_buffers = Buffers
    } = State
) ->
    case validate_push_stream(PushId, MaxPushId, Promised, Received, Cancelled) of
        ok ->
            correlate_push_stream(StreamId, PushId, Rest, Fin, State);
        {error, cancelled} ->
            %% RFC 9114 Section 7.2.3: a push we cancelled arrived all the
            %% same; reading is aborted and the rest of it ignored.
            _ = quic:stop_sending(State#state.quic_conn, StreamId, ?H3_REQUEST_CANCELLED),
            {ok,
                ignore_uni_stream(StreamId, (abandon_sections(StreamId, State))#state{
                    uni_stream_buffers = maps:remove(StreamId, Buffers)
                })};
        {error, Reason} ->
            {error, Reason, State}
    end.

%% Correlate push stream with PUSH_PROMISE
correlate_push_stream(
    StreamId,
    PushId,
    Rest,
    Fin,
    #state{
        uni_stream_buffers = Buffers,
        promised_pushes = Promised,
        received_pushes = Received,
        owner = Owner
    } = State
) ->
    case maps:find(PushId, Promised) of
        {ok, {ReqStreamId, Headers}} ->
            %% Valid push stream - register with frame state tracking
            %% Push streams must receive HEADERS first, then DATA (RFC 9114 Section 4.6)
            PushStream = #h3_stream{
                id = StreamId,
                type = push,
                state = open,
                method = proplists:get_value(<<":method">>, plain_fields(Headers)),
                frame_state = expecting_headers
            },
            State1 = State#state{
                uni_stream_buffers = maps:remove(StreamId, Buffers),
                received_pushes = maps:put(PushId, PushStream, Received),
                promised_pushes = maps:remove(PushId, Promised)
            },
            %% Notify owner that push stream started
            Owner ! {quic_h3, self(), {push_stream, PushId, ReqStreamId, Headers}},
            %% Process remaining data as frames
            maybe_process_push_rest(StreamId, PushId, Rest, Fin, State1);
        error ->
            %% RFC 9114 Section 4.6: the stream can come before its
            %% PUSH_PROMISE. It is held, within max_buffered_body, and
            %% read again from its push ID once the promise arrives. A
            %% second stream with the same push ID is an H3_ID_ERROR.
            Marker = {push_pending, quic_varint:encode(PushId)},
            case lists:member(Marker, maps:values(maps:remove(StreamId, Buffers))) of
                true ->
                    {error, {connection_error, ?H3_ID_ERROR, <<"duplicate push stream">>}, State};
                false ->
                    hold_stream_data(StreamId, Rest, Fin, State#state{
                        uni_stream_buffers = Buffers#{StreamId => Marker}
                    })
            end
    end.

%% Process remaining data on push stream if any
maybe_process_push_rest(_StreamId, _PushId, <<>>, _Fin, State) ->
    {ok, State};
maybe_process_push_rest(StreamId, PushId, Rest, Fin, State) ->
    handle_push_stream_data(StreamId, PushId, Rest, Fin, State).

%% Validate push stream constraints
validate_push_stream(PushId, MaxPushId, _Promised, Received, Cancelled) ->
    cond_validate([
        {PushId > MaxPushId, {connection_error, ?H3_ID_ERROR, <<"push ID exceeds MAX_PUSH_ID">>}},
        {
            maps:is_key(PushId, Received),
            {connection_error, ?H3_ID_ERROR, <<"duplicate push stream">>}
        },
        {
            sets:is_element(PushId, Cancelled),
            %% Cancelled push - ignore stream silently (already cancelled)
            cancelled
        }
    ]).

cond_validate([]) -> ok;
cond_validate([{true, cancelled} | _]) -> {error, cancelled};
cond_validate([{true, Error} | _]) -> {error, Error};
cond_validate([{false, _} | Rest]) -> cond_validate(Rest).

%% Process frames on push stream (client-side)
%% Push streams can only contain HEADERS and DATA frames
handle_push_stream_data(
    StreamId,
    PushId,
    Data,
    Fin,
    #state{stream_buffers = Buffers} = State
) ->
    Buffer = quic_h3_buffer:append(maps:get(StreamId, Buffers, <<>>), Data),
    case is_map_key(StreamId, State#state.blocked_streams) of
        true -> hold_push_behind_blocked(StreamId, PushId, Buffer, Fin, State);
        false -> read_push_stream(StreamId, PushId, Buffer, Fin, State)
    end.

read_push_stream(StreamId, PushId, Buffer, Fin, #state{stream_buffers = Buffers} = State) ->
    case not Fin andalso quic_h3_buffer:size(Buffer) < push_frame_await(PushId, State) of
        true ->
            keep_push_rest(StreamId, PushId, Buffer, Fin, Buffers, State);
        false ->
            Combined = quic_h3_buffer:to_binary(Buffer),
            read_push_frames(StreamId, PushId, Combined, Fin, State)
    end.

read_push_frames(StreamId, PushId, Combined, Fin, #state{stream_buffers = Buffers} = State0) ->
    State = set_push_frame_await(PushId, 0, State0),
    case process_push_frames(StreamId, PushId, Combined, Fin, State) of
        {blocked, Rest, State1} ->
            hold_push_behind_blocked(StreamId, PushId, Rest, Fin, State1);
        {ok, Rest, State1} ->
            Truncated = Fin andalso (Rest =/= <<>> orelse push_data_remaining(PushId, State1) > 0),
            case Truncated of
                true ->
                    %% Stream ended inside an H3 frame (RFC 9114 §7.1).
                    {error, {connection_error, ?H3_FRAME_ERROR, <<"push stream ended mid-frame">>},
                        State};
                false ->
                    Await = quic_h3_frame:frame_size(Rest),
                    State2 = set_push_frame_await(PushId, Await, State1),
                    keep_push_rest(StreamId, PushId, Rest, Fin, Buffers, State2)
            end;
        {error, Reason} ->
            {error, Reason, State}
    end.

%% A partial frame left on a push stream is bounded like any other.
keep_push_rest(StreamId, PushId, Rest, Fin, Buffers, State) ->
    case partial_frame_fits(StreamId, Rest, State) of
        true ->
            Buffers1 =
                case Rest of
                    <<>> -> maps:remove(StreamId, Buffers);
                    _ -> Buffers#{StreamId => quic_h3_buffer:keep(Rest)}
                end,
            finish_push(StreamId, PushId, Fin, State#state{stream_buffers = Buffers1});
        false ->
            fail_push(StreamId, PushId, ?H3_EXCESSIVE_LOAD, State)
    end.

%% RFC 9204 Section 2.1.2: what follows a blocked field section on a push
%% stream is kept, with the stream's FIN, like on a request stream, and
%% counts against max_buffered_body. Over it, the push is given up.
hold_push_behind_blocked(StreamId, PushId, Held, Fin, State) ->
    #state{blocked_streams = Blocked, stream_buffers = Buffers} = State,
    case blocked_bytes_fit(StreamId, Held, State) of
        false ->
            fail_push(StreamId, PushId, ?H3_EXCESSIVE_LOAD, State);
        true ->
            #{StreamId := {RIC, HeaderBlock, _Fin}} = Blocked,
            Buffers1 =
                case Held of
                    <<>> -> maps:remove(StreamId, Buffers);
                    _ -> Buffers#{StreamId => quic_h3_buffer:keep(Held)}
                end,
            {ok, State#state{
                blocked_streams = Blocked#{StreamId := {RIC, HeaderBlock, Fin}},
                stream_buffers = Buffers1
            }}
    end.

%% One push is given up: its stream is no longer read, the server is told
%% and so is the owner. The connection and its other streams go on. A
%% malformed pushed response ends this way, with H3_MESSAGE_ERROR (RFC
%% 9114 Section 4.1.2).
fail_push(StreamId, PushId, Code, #state{owner = Owner} = State) ->
    _ = quic:stop_sending(State#state.quic_conn, StreamId, Code),
    Owner ! {quic_h3, self(), {push_cancelled, PushId}},
    cleanup_push_stream(PushId, StreamId, do_cancel_push(PushId, State)).

%% RFC 9114 Section 4.1: a pushed response ends at its stream's FIN,
%% whichever delivery brings it.
finish_push(StreamId, PushId, true, #state{received_pushes = Received, owner = Owner} = State) ->
    case Received of
        #{PushId := #h3_stream{id = StreamId, frame_state = expecting_data} = Stream} ->
            apply_push_data(StreamId, PushId, <<>>, true, Stream, Owner, Received, State);
        #{PushId := #h3_stream{id = StreamId, frame_state = complete}} ->
            Owner ! {quic_h3, self(), {push_complete, PushId}},
            cleanup_push_stream(PushId, StreamId, State);
        _ ->
            {ok, State}
    end;
finish_push(_StreamId, _PushId, false, State) ->
    {ok, State}.

%% Process frames on push stream
process_push_frames(StreamId, PushId, Data, Fin, State) ->
    case quic_h3_frame:decode_streaming(Data, push_data_remaining(PushId, State)) of
        {data, <<>>, Remaining, Rest} when Remaining > 0 ->
            {ok, Rest, set_push_data_remaining(PushId, Remaining, State)};
        {data, Piece, Remaining, Rest} ->
            State0 = set_push_data_remaining(PushId, Remaining, State),
            PieceFin = Fin andalso Remaining =:= 0 andalso Rest =:= <<>>,
            process_push_frame(StreamId, PushId, {data, Piece}, PieceFin, Rest, Fin, State0);
        {ok, Frame, Rest} ->
            process_push_frame(
                StreamId, PushId, Frame, Fin andalso Rest =:= <<>>, Rest, Fin, State
            );
        {error, {h2_reserved_frame, Type}} ->
            {error,
                {connection_error, ?H3_FRAME_UNEXPECTED,
                    iolist_to_binary(io_lib:format("reserved HTTP/2 frame type: 0x~.16B", [Type]))}};
        {error, {unexpected_frame, Type}} ->
            {error, unexpected_frame(Type)};
        %% RFC 9114 Section 4.1: no PUSH_PROMISE on a push stream.
        {error, {frame_error, push_promise, _}} ->
            {error, unexpected_frame(?H3_FRAME_PUSH_PROMISE)};
        {error, {frame_error, FrameType, Reason}} ->
            {error,
                {connection_error, ?H3_FRAME_ERROR,
                    iolist_to_binary(
                        io_lib:format("malformed ~p on push: ~p", [FrameType, Reason])
                    )}};
        {more, _} ->
            {ok, Data, State}
    end.

process_push_frame(StreamId, PushId, Frame, FrameFin, Rest, Fin, State) ->
    case handle_push_frame(StreamId, PushId, Frame, FrameFin, State) of
        {ok, State1} when not is_map_key(PushId, State1#state.received_pushes) ->
            %% The push is over, complete or given up: nothing more is read.
            {ok, <<>>, State1};
        {ok, State1} ->
            process_push_frames(StreamId, PushId, Rest, Fin, State1);
        {blocked, State1} ->
            {blocked, Rest, State1};
        {error, Reason} ->
            {error, Reason}
    end.

%% Bytes of the push stream's current DATA frame still to arrive.
push_data_remaining(PushId, #state{received_pushes = Received}) ->
    case maps:get(PushId, Received, undefined) of
        #h3_stream{data_remaining = Remaining} -> Remaining;
        undefined -> 0
    end.

set_push_data_remaining(PushId, Remaining, #state{received_pushes = Received} = State) ->
    case maps:find(PushId, Received) of
        {ok, Stream} ->
            Stream1 = Stream#h3_stream{data_remaining = Remaining},
            State#state{received_pushes = Received#{PushId => Stream1}};
        error ->
            State
    end.

push_frame_await(PushId, #state{received_pushes = Received}) ->
    case Received of
        #{PushId := #h3_stream{frame_await = Await}} -> Await;
        #{} -> 0
    end.

set_push_frame_await(PushId, Await, #state{received_pushes = Received} = State) ->
    case Received of
        #{PushId := #h3_stream{frame_await = Await}} ->
            State;
        #{PushId := Stream} ->
            State#state{
                received_pushes = Received#{PushId := Stream#h3_stream{frame_await = Await}}
            };
        #{} ->
            State
    end.

%% Handle individual frames on push stream
%% RFC 9114 Section 4.6: Push streams only carry HEADERS and DATA
%% HEADERS must come first, then DATA. Zero or more interim 1xx responses
%% may precede the final response.
handle_push_frame(
    StreamId,
    PushId,
    {headers, HeaderBlock},
    Fin,
    #state{qpack_decoder = Decoder, owner = Owner, received_pushes = Received} = State
) ->
    case maps:get(PushId, Received, undefined) of
        #h3_stream{id = StreamId, frame_state = expecting_headers} ->
            handle_push_headers(StreamId, PushId, HeaderBlock, Fin, Decoder, Owner, State);
        #h3_stream{id = StreamId, frame_state = expecting_data} = Stream ->
            %% RFC 9114 Section 4.1: HEADERS after the content are the trailers.
            handle_push_trailers(
                StreamId, PushId, HeaderBlock, Fin, Decoder, Owner, Stream, State
            );
        #h3_stream{id = StreamId, frame_state = complete} ->
            {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"HEADERS after push trailers">>}};
        undefined ->
            %% Push stream not correlated (should not happen in normal flow)
            {error, {connection_error, ?H3_ID_ERROR, <<"unknown push stream">>}}
    end;
handle_push_frame(
    StreamId,
    PushId,
    {data, Payload},
    Fin,
    #state{owner = Owner, received_pushes = Received} = State
) ->
    case maps:get(PushId, Received, undefined) of
        #h3_stream{id = StreamId, frame_state = expecting_headers} ->
            %% DATA before HEADERS - protocol error
            {error,
                {connection_error, ?H3_FRAME_UNEXPECTED, <<"DATA before HEADERS on push stream">>}};
        #h3_stream{id = StreamId, frame_state = expecting_data} = Stream ->
            apply_push_data(StreamId, PushId, Payload, Fin, Stream, Owner, Received, State);
        #h3_stream{id = StreamId, frame_state = complete} ->
            {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"DATA after push trailers">>}};
        undefined ->
            {error, {connection_error, ?H3_ID_ERROR, <<"unknown push stream">>}}
    end;
%% Invalid frames on push stream
handle_push_frame(_StreamId, _PushId, {settings, _}, _Fin, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"SETTINGS on push stream">>}};
handle_push_frame(_StreamId, _PushId, {goaway, _}, _Fin, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"GOAWAY on push stream">>}};
handle_push_frame(_StreamId, _PushId, {push_promise, _, _}, _Fin, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PUSH_PROMISE on push stream">>}};
handle_push_frame(_StreamId, _PushId, {max_push_id, _}, _Fin, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"MAX_PUSH_ID on push stream">>}};
handle_push_frame(_StreamId, _PushId, {cancel_push, _}, _Fin, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"CANCEL_PUSH on push stream">>}};
handle_push_frame(_StreamId, _PushId, {unknown, ?H3_FRAME_WT_STREAM, _}, _Fin, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"WT_STREAM on push stream">>}};
handle_push_frame(_StreamId, _PushId, {unknown, Type, _}, _Fin, _State) when
    ?IS_PRIORITY_UPDATE(Type)
->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PRIORITY_UPDATE on push stream">>}};
handle_push_frame(_StreamId, _PushId, {unknown, _Type, _Payload}, _Fin, State) ->
    %% Unknown frame types are ignored per RFC 9114
    {ok, State}.

%% Helper to handle HEADERS frame on push stream.
%% Applies the same validation as regular response headers (size, field names,
%% pseudo-headers, request-pseudo rejection, status range) and supports
%% interim 1xx responses (RFC 9114 §4.1).
handle_push_headers(
    StreamId, PushId, HeaderBlock, Fin, Decoder, Owner, #state{received_pushes = Received} = State
) ->
    case decode_field_section(HeaderBlock, Decoder, State) of
        {{ok, Headers}, Decoder1} ->
            State1 = send_section_ack(StreamId, HeaderBlock, State#state{qpack_decoder = Decoder1}),
            validate_and_deliver_push_response(
                StreamId, PushId, Headers, Fin, Owner, Received, State1
            );
        {{error, field_section_too_large}, _Decoder1} ->
            {error,
                {connection_error, ?H3_EXCESSIVE_LOAD,
                    <<"push field section exceeds SETTINGS_MAX_FIELD_SECTION_SIZE">>}};
        {{blocked, RIC}, Decoder1} ->
            block_push_stream(StreamId, {RIC, HeaderBlock, Fin}, State#state{
                qpack_decoder = Decoder1
            });
        {{error, Reason}, _Decoder1} ->
            {error, {connection_error, ?H3_QPACK_DECOMPRESSION_FAILED, Reason}}
    end.

validate_and_deliver_push_response(StreamId, PushId, Decoded, Fin, Owner, Received, State) ->
    Headers = plain_fields(Decoded),
    case validate_push_response_headers(Headers) of
        {ok, Status} ->
            Stream = push_stream_with_state(StreamId, Received, PushId, expecting_headers),
            case count_interim(Headers, Stream#h3_stream{status = Status}, State) of
                {ok, Stream1} ->
                    Owner ! {quic_h3, self(), {push_response, PushId, Status, Decoded}},
                    deliver_push_response_finalize(
                        StreamId,
                        PushId,
                        Status,
                        Headers,
                        Fin,
                        Owner,
                        Received#{PushId => Stream1},
                        State
                    );
                too_large ->
                    fail_push(StreamId, PushId, ?H3_EXCESSIVE_LOAD, State)
            end;
        {error, _Reason} ->
            fail_push(StreamId, PushId, ?H3_MESSAGE_ERROR, State)
    end.

deliver_push_response_finalize(StreamId, PushId, Status, Headers, true, Owner, Received, State) ->
    Stream = (push_stream_with_state(StreamId, Received, PushId, complete))#h3_stream{
        status = Status,
        content_length = extract_content_length(Headers)
    },
    case content_complete(Stream) of
        true ->
            Owner ! {quic_h3, self(), {push_complete, PushId}},
            cleanup_push_stream(PushId, StreamId, State);
        false ->
            fail_push(StreamId, PushId, ?H3_MESSAGE_ERROR, State)
    end;
deliver_push_response_finalize(
    StreamId, PushId, Status, _Headers, false, _Owner, Received, State
) when
    is_integer(Status), Status >= 100, Status < 200
->
    %% Interim response - keep expecting_headers for another interim or final.
    Stream = push_stream_with_state(StreamId, Received, PushId, expecting_headers),
    Stream1 = Stream#h3_stream{status = Status},
    {ok, State#state{received_pushes = Received#{PushId => Stream1}}};
deliver_push_response_finalize(
    StreamId, PushId, Status, Headers, false, _Owner, Received, State
) ->
    Stream = push_stream_with_state(StreamId, Received, PushId, expecting_data),
    CL = extract_content_length(Headers),
    Stream1 = Stream#h3_stream{
        status = Status,
        headers = Headers,
        content_length = CL
    },
    {ok, State#state{received_pushes = Received#{PushId => Stream1}}}.

push_stream_with_state(StreamId, Received, PushId, FrameState) ->
    Existing =
        case maps:find(PushId, Received) of
            {ok, S} -> S;
            error -> #h3_stream{id = StreamId, type = push, state = open}
        end,
    Existing#h3_stream{frame_state = FrameState}.

extract_content_length(Headers) ->
    case lists:keyfind(<<"content-length">>, 1, Headers) of
        {_, Value} ->
            try binary_to_integer(Value) of
                N when N >= 0 -> N;
                _ -> undefined
            catch
                _:_ -> undefined
            end;
        false ->
            undefined
    end.

%% RFC 9114 §4.1.2: push DATA must respect content-length if advertised.
apply_push_data(StreamId, PushId, Payload, Fin, Stream, Owner, Received, State) ->
    case (Payload =/= <<>>) andalso carries_no_content(Stream) of
        true ->
            fail_push(StreamId, PushId, ?H3_MESSAGE_ERROR, State);
        false ->
            apply_push_body(StreamId, PushId, Payload, Fin, Stream, Owner, Received, State)
    end.

apply_push_body(StreamId, PushId, Payload, Fin, Stream, Owner, Received, State) ->
    Received0 = Received,
    Size = byte_size(Payload),
    NewReceived = Stream#h3_stream.body_received + Size,
    CL = push_content_length(Stream),
    case cl_data_check(CL, NewReceived, Fin) of
        ok ->
            (Payload =:= <<>> andalso not Fin) orelse
                (Owner ! {quic_h3, self(), {push_data, PushId, Payload, Fin}}),
            Stream1 = Stream#h3_stream{body_received = NewReceived},
            case Fin of
                true ->
                    Owner ! {quic_h3, self(), {push_complete, PushId}},
                    cleanup_push_stream(PushId, StreamId, State);
                false ->
                    {ok, State#state{received_pushes = Received0#{PushId => Stream1}}}
            end;
        {error, Code} ->
            fail_push(StreamId, PushId, Code, State)
    end.

%% RFC 9110 Section 8.6: on a no-content push the Content-Length is not a body length.
push_content_length(Stream) ->
    case carries_no_content(Stream) of
        true -> undefined;
        false -> Stream#h3_stream.content_length
    end.

cl_data_check(undefined, _Received, _Fin) ->
    ok;
cl_data_check(CL, Received, _Fin) when Received > CL ->
    {error, ?H3_MESSAGE_ERROR};
cl_data_check(CL, Received, true) when Received < CL ->
    {error, ?H3_MESSAGE_ERROR};
cl_data_check(_, _, _) ->
    ok.

%% Handle trailers on a push stream. Applies the same validation as regular
%% stream trailers (§4.1.2): no pseudo-headers, no forbidden connection-
%% specific fields, Content-Length matches response headers, body size
%% agrees with advertised content-length.
handle_push_trailers(StreamId, PushId, HeaderBlock, Fin, Decoder, Owner, Stream, State) ->
    case decode_field_section(HeaderBlock, Decoder, State) of
        {{error, field_section_too_large}, _Decoder1} ->
            %% Trailers over our limit cost only this push.
            fail_push(StreamId, PushId, ?H3_EXCESSIVE_LOAD, State);
        {{ok, Decoded}, Decoder1} ->
            Trailers = plain_fields(Decoded),
            State1 = send_section_ack(StreamId, HeaderBlock, State#state{qpack_decoder = Decoder1}),
            try
                validate_field_names_and_values(Trailers),
                case validate_trailer_headers(Trailers, Stream) of
                    ok -> ok;
                    {error, Reason} -> throw({trailer_error, Reason})
                end,
                case
                    cl_data_check(
                        push_content_length(Stream),
                        Stream#h3_stream.body_received,
                        true
                    )
                of
                    ok ->
                        Owner ! {quic_h3, self(), {push_trailers, PushId, Decoded}},
                        Done = Stream#h3_stream{trailers = Trailers, frame_state = complete},
                        Pushes = State1#state.received_pushes,
                        finish_push(
                            StreamId, PushId, Fin, State1#state{
                                received_pushes = Pushes#{PushId => Done}
                            }
                        );
                    {error, Code} ->
                        fail_push(StreamId, PushId, Code, State1)
                end
            catch
                throw:{header_error, _} ->
                    fail_push(StreamId, PushId, ?H3_MESSAGE_ERROR, State1);
                throw:{trailer_error, _} ->
                    fail_push(StreamId, PushId, ?H3_MESSAGE_ERROR, State1)
            end;
        {{blocked, RIC}, Decoder1} ->
            block_push_stream(StreamId, {RIC, HeaderBlock, Fin}, State#state{
                qpack_decoder = Decoder1
            });
        {{error, Reason}, _Decoder1} ->
            {error, {connection_error, ?H3_QPACK_DECOMPRESSION_FAILED, Reason}}
    end.

%% Validate push response headers (RFC 9114 §4.6 + §4.2).
%% Applies the same malformed-message rules as regular responses.
validate_push_response_headers(Headers) ->
    try
        validate_field_names_and_values(Headers),
        check_duplicate_headers(Headers),
        case proplists:get_value(<<":status">>, Headers) of
            undefined ->
                {error, <<"missing :status in push response">>};
            StatusBin ->
                validate_push_response_status(StatusBin, Headers)
        end
    catch
        throw:{header_error, {invalid_field, _, _}} ->
            {error, <<"malformed push response header">>};
        throw:{header_error, _} ->
            {error, <<"invalid push response header">>}
    end.

validate_push_response_status(StatusBin, Headers) ->
    try binary_to_integer(StatusBin) of
        101 ->
            %% RFC 9114 Section 4.5: HTTP/3 has no 101 (Switching Protocols).
            {error, <<"101 in push response">>};
        Status when Status >= 100, Status < 600 ->
            case has_request_pseudo_headers(Headers) of
                true -> {error, <<"request pseudo-header in push response">>};
                false -> {ok, Status}
            end;
        _ ->
            {error, <<"invalid :status value">>}
    catch
        _:_ -> {error, <<"invalid :status value">>}
    end.

%% Check if headers contain request pseudo-headers (forbidden in responses)
has_request_pseudo_headers(Headers) ->
    lists:any(
        fun({K, _}) ->
            K =:= <<":method">> orelse K =:= <<":path">> orelse
                K =:= <<":scheme">> orelse K =:= <<":authority">>
        end,
        Headers
    ).

%% Clean up push stream state after completion (client-side)
%% Also cleans local_cancelled_pushes to prevent unbounded set growth
cleanup_push_stream(
    PushId,
    StreamId,
    #state{
        received_pushes = Received,
        stream_buffers = Buffers,
        local_cancelled_pushes = LocalCancelled
    } = State
) ->
    {ok, State#state{
        received_pushes = maps:remove(PushId, Received),
        stream_buffers = maps:remove(StreamId, Buffers),
        local_cancelled_pushes = sets:del_element(PushId, LocalCancelled)
    }}.

%% Handle CANCEL_PUSH from client (server-side)
%% Client is cancelling a push they don't want
handle_cancel_push_server(
    PushId,
    #state{
        next_push_id = NextPushId,
        push_streams = PushStreams,
        quic_conn = QuicConn
    } = State
) ->
    %% RFC 9114 Section 7.2.3: an ID no PUSH_PROMISE has mentioned is H3_ID_ERROR.
    case PushId >= NextPushId of
        true ->
            {error, {connection_error, ?H3_ID_ERROR, <<"invalid CANCEL_PUSH ID">>}};
        false ->
            %% Check if push stream already exists
            case maps:find(PushId, PushStreams) of
                {ok, {StreamId, _Stream}} ->
                    %% Push stream active - reset it
                    quic:reset_stream(QuicConn, StreamId, ?H3_REQUEST_CANCELLED),
                    {ok, State#state{push_streams = maps:remove(PushId, PushStreams)}};
                error ->
                    %% Already sent, or never promised: a push stream is
                    %% opened with its promise, so there is none to hold back.
                    {ok, State}
            end
    end.

%% Handle CANCEL_PUSH from server (client-side)
%% Server is withdrawing a push promise
handle_cancel_push_client(
    PushId,
    #state{
        local_max_push_id = MaxPushId,
        promised_pushes = Promised,
        received_pushes = Received,
        owner = Owner
    } = State
) ->
    %% Validate push ID
    case MaxPushId =:= undefined orelse PushId > MaxPushId of
        true ->
            %% Invalid push ID
            {error, {connection_error, ?H3_ID_ERROR, <<"invalid CANCEL_PUSH ID">>}};
        false ->
            %% Remove from promised and received, notify owner
            State1 = (ignore_push_stream(PushId, State))#state{
                promised_pushes = maps:remove(PushId, Promised),
                received_pushes = maps:remove(PushId, Received)
            },
            Owner ! {quic_h3, self(), {push_cancelled, PushId}},
            {ok, State1}
    end.

handle_request_stream_data(StreamId, Data, Fin, #state{streams = Streams} = State) ->
    case Streams of
        #{StreamId := Known} ->
            read_request_stream(StreamId, Data, Fin, Known, State);
        _ when ?IS_PEER_STREAM(StreamId, State) ->
            new_peer_request(StreamId, Data, Fin, State);
        _ ->
            read_request_stream(StreamId, Data, Fin, new_request_stream(StreamId, State), State)
    end.

accepted_request(StreamId, #state{last_stream_id = Last} = State) when
    Last =:= undefined; StreamId > Last
->
    State#state{last_stream_id = StreamId};
accepted_request(_StreamId, State) ->
    State.

read_request_stream(StreamId, Data, Fin, Stream0, #state{stream_buffers = Buffers} = State) ->
    Stream = Stream0#h3_stream{received = Stream0#h3_stream.received + byte_size(Data)},
    Buffer = quic_h3_buffer:append(maps:get(StreamId, Buffers, <<>>), Data),
    handle_request_stream_data(StreamId, Buffer, Fin, Stream, State).

%% Every bidirectional stream the peer opens and no stream type handler
%% claimed starts here. RFC 9114 Section 5.2: a server that sent GOAWAY
%% rejects the requests at or above its identifier, before anyone sees them.
new_peer_request(StreamId, _Data, Fin, #state{role = server, goaway_id = GoawayId} = State0) when
    is_integer(GoawayId), StreamId >= GoawayId
->
    {_Stopped, #state{quic_conn = QuicConn} = State} = take_unread(StreamId, State0),
    _ = quic:reset_stream(QuicConn, StreamId, ?H3_REQUEST_REJECTED),
    Fin orelse quic:stop_sending(QuicConn, StreamId, ?H3_REQUEST_REJECTED),
    Rejected = (new_request_stream(StreamId, State))#h3_stream{state = closed, reset = not Fin},
    {ok, store_stream(StreamId, Rejected, abandon_sections(StreamId, State))};
new_peer_request(StreamId, Data, Fin, #state{role = server} = State) ->
    {Stopped, State1} = take_unread(StreamId, accepted_request(StreamId, State)),
    Stream = stop_response(StreamId, Stopped, new_request_stream(StreamId, State1), State1),
    read_request_stream(StreamId, Data, Fin, Stream, State1);
%% RFC 9114 Section 6.1: HTTP/3 has no server-initiated bidirectional
%% stream; only one a stream type handler claimed is allowed.
new_peer_request(_StreamId, _Data, _Fin, #state{role = client} = State) ->
    {error,
        {connection_error, ?H3_STREAM_CREATION_ERROR, <<"server-initiated bidirectional stream">>},
        State}.

handle_request_stream_data(StreamId, _Data, true, #h3_stream{state = closed}, State) ->
    %% The peer has finished a stream this side gave up on.
    {ok, State#state{streams = maps:remove(StreamId, State#state.streams)}};
handle_request_stream_data(_StreamId, _Data, false, #h3_stream{state = closed}, State) ->
    {ok, State};
handle_request_stream_data(StreamId, Buffer, Fin, Stream, State) when
    is_map_key(StreamId, State#state.blocked_streams)
->
    {ok, hold_behind_blocked(StreamId, Buffer, Fin, Stream, State)};
handle_request_stream_data(StreamId, Buffer, Fin, Stream, State) ->
    case not Fin andalso quic_h3_buffer:size(Buffer) < Stream#h3_stream.frame_await of
        true ->
            Buffers = State#state.stream_buffers,
            {ok, keep_request_rest(StreamId, Buffer, Fin, Stream, Buffers, State)};
        false ->
            Combined = quic_h3_buffer:to_binary(Buffer),
            read_request_frames(StreamId, Combined, Fin, Stream, State)
    end.

read_request_frames(
    StreamId, Combined, Fin, Stream0, #state{stream_buffers = Buffers} = State
) ->
    Stream = Stream0#h3_stream{frame_await = 0},
    case process_request_frames(StreamId, Combined, Fin, Stream, State) of
        {blocked, Rest, Stream1, State1} ->
            {ok, hold_behind_blocked(StreamId, Rest, Fin, Stream1, State1)};
        {ok, Rest, #h3_stream{data_remaining = Owed}, _State1} when
            Fin andalso (Rest =/= <<>> orelse Owed > 0)
        ->
            %% Stream ended inside an H3 frame: truncated (RFC 9114 §7.1).
            {error, {connection_error, ?H3_FRAME_ERROR, <<"stream ended mid-frame">>}, State};
        {ok, Rest, Stream1, State1} ->
            %% RFC 9114 §4.1: the message ends when the stream ends, not at
            %% a frame boundary. A peer that sends its FIN in a bare final
            %% QUIC frame (quic-go does) otherwise leaves the application
            %% waiting for a fin-marked delivery that never comes.
            {Stream2, State2} =
                case Fin of
                    true -> finish_request_stream(StreamId, Stream1, State1);
                    false -> {Stream1, State1}
                end,
            Stream3 = Stream2#h3_stream{frame_await = quic_h3_frame:frame_size(Rest)},
            {ok, keep_request_rest(StreamId, Rest, Fin, Stream3, Buffers, State2)};
        {error, Reason} ->
            {error, Reason, State}
    end.

keep_request_rest(StreamId, Rest, Fin, Stream, Buffers, State) ->
    case partial_frame_fits(StreamId, Rest, State) of
        true ->
            Buffers1 =
                case Rest of
                    <<>> -> maps:remove(StreamId, Buffers);
                    _ -> Buffers#{StreamId => quic_h3_buffer:keep(Rest)}
                end,
            State1 = State#state{stream_buffers = Buffers1},
            store_stream(StreamId, report_overhead(StreamId, Stream, State1), State1);
        false ->
            {Closed, State1} = fail_request_stream(
                StreamId, ?H3_EXCESSIVE_LOAD, Fin, Stream, State
            ),
            store_stream(StreamId, Closed, State1#state{
                stream_buffers = maps:remove(StreamId, Buffers)
            })
    end.

%% RFC 9204 Section 2.1.2: a field section waiting for the encoder stream
%% blocks its stream, so what follows it is kept, with the stream's FIN in
%% the blocked entry, and read once the section decodes. The bytes kept
%% count against max_buffered_body.
hold_behind_blocked(StreamId, Held, Fin, Stream, State) ->
    #state{blocked_streams = Blocked, stream_buffers = Buffers} = State,
    case blocked_bytes_fit(StreamId, Held, State) of
        false ->
            {Closed, State1} = fail_request_stream(
                StreamId, ?H3_EXCESSIVE_LOAD, Fin, Stream, State
            ),
            store_stream(StreamId, Closed, State1#state{
                stream_buffers = maps:remove(StreamId, Buffers)
            });
        true ->
            #{StreamId := {RIC, HeaderBlock, _Fin}} = Blocked,
            Buffers1 =
                case Held of
                    <<>> -> maps:remove(StreamId, Buffers);
                    _ -> Buffers#{StreamId => quic_h3_buffer:keep(Held)}
                end,
            State1 = State#state{
                blocked_streams = Blocked#{StreamId := {RIC, HeaderBlock, Fin}},
                stream_buffers = Buffers1
            },
            Stream1 = report_overhead(StreamId, Stream, State1),
            State1#state{streams = (State1#state.streams)#{StreamId => Stream1}}
    end.

%% Keeping Held on StreamId leaves what the connection holds within
%% max_buffered_body: the other streams' partial frames and bytes behind
%% blocked HEADERS, and the bodies waiting for a handler. Partial frames
%% count only for what they come to past frame_allowance/1. HEADERS within
%% max_field_section_size are so taken in pieces, however little
%% max_buffered_body leaves, when no other stream holds a partial frame.
%% Several at once, or a longer frame of an unknown type, can still be
%% refused where the same bytes in whole frames would not.
partial_frame_fits(_StreamId, <<>>, _State) ->
    true;
partial_frame_fits(StreamId, Held, State) ->
    {Frames, Blocked} = kept_elsewhere(StreamId, State),
    case Frames + quic_h3_buffer:size(Held) - frame_allowance(State) of
        Over when Over =< 0 -> true;
        Over -> State#state.buffered_bytes + Blocked + Over =< State#state.max_buffered_body
    end.

%% The same for bytes kept behind a blocked field section.
blocked_bytes_fit(_StreamId, <<>>, _State) ->
    true;
blocked_bytes_fit(StreamId, Held, State) ->
    Others = State#state.buffered_bytes + buffered_elsewhere(StreamId, State),
    Total = Others + quic_h3_buffer:size(Held),
    Total =< State#state.max_buffered_body.

%% What streams other than StreamId keep and max_buffered_body counts.
buffered_elsewhere(StreamId, State) ->
    {Frames, Blocked} = kept_elsewhere(StreamId, State),
    Blocked + max(0, Frames - frame_allowance(State)).

%% Room for the largest HEADERS we said we take.
frame_allowance(#state{local_max_field_section_size = Max}) ->
    min(Max, ?H3_MAX_FRAME_SIZE).

%% Bytes streams other than StreamId keep of partial frames, and behind
%% blocked field sections.
kept_elsewhere(StreamId, #state{stream_buffers = Buffers, blocked_streams = BlockedStreams}) ->
    maps:fold(
        fun
            (Id, _Buffer, Kept) when Id =:= StreamId ->
                Kept;
            (Id, Buffer, {Frames, Blocked}) when is_map_key(Id, BlockedStreams) ->
                {Frames, Blocked + quic_h3_buffer:size(Buffer)};
            (_Id, Buffer, {Frames, Blocked}) ->
                {Frames + quic_h3_buffer:size(Buffer), Blocked}
        end,
        {0, 0},
        Buffers
    ).

%% RFC 9114 Section 7.2.4.1: unknown settings are ignored. The known ones
%% are kept, and up to 32 others, reserved ones aside, for an extension to
%% read with get_peer_settings/1.
kept_peer_settings(Settings) ->
    Unknown = lists:sort([
        {Id, Value}
     || {Id, Value} <- maps:to_list(Settings),
        is_integer(Id),
        not (Id >= 16#21 andalso quic_h3_frame:is_reserved_setting(Id))
    ]),
    Known = maps:filter(fun(Key, _) -> is_atom(Key) end, Settings),
    maps:merge(Known, maps:from_list(lists:sublist(Unknown, 32))).

%% The stream's FIN arrived after the last complete frame. If the body
%% was already closed by a fin-marked frame delivery this is a no-op;
%% an open body gets its final empty fin-marked delivery here.
finish_request_stream(_StreamId, #h3_stream{state = closed} = Stream, State) ->
    {Stream, State};
finish_request_stream(
    StreamId, #h3_stream{frame_state = expecting_data} = Stream, State
) ->
    %% A bare fin still leaves an entry a handler may come for, so it goes
    %% through the same admission check as a piece with a payload.
    Delivered =
        case content_complete(Stream) of
            true -> deliver_body(StreamId, <<>>, true, Stream, State);
            false -> {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}}
        end,
    finished_or_reset(StreamId, Delivered, Stream, State);
finish_request_stream(
    StreamId,
    #h3_stream{frame_state = expecting_headers} = Stream,
    #state{role = server, quic_conn = QuicConn} = State
) ->
    %% RFC 9114 Section 4.1: the request ended with no HEADERS to answer.
    %% The application never saw it, so only the peer is told.
    quic:reset_stream(QuicConn, StreamId, ?H3_REQUEST_INCOMPLETE),
    {Stream#h3_stream{frame_state = complete, state = closed}, State};
finish_request_stream(
    StreamId, #h3_stream{frame_state = complete, state = StreamState} = Stream, State
) when StreamState =:= open; StreamState =:= half_closed_local ->
    %% Trailers came ahead of the FIN.
    Delivered = end_body_after_trailers(StreamId, close_half(remote, Stream), State),
    finished_or_reset(StreamId, Delivered, Stream, State);
finish_request_stream(_StreamId, Stream, State) ->
    {Stream, State}.

finished_or_reset(_StreamId, {ok, Stream1, State1}, _Stream, _State) ->
    {Stream1, State1};
finished_or_reset(StreamId, {error, {stream_reset, _StreamId, Code}}, Stream, State) ->
    fail_request_stream(StreamId, Code, true, Stream#h3_stream{frame_state = complete}, State).

%% The Status argument is what the response says. A `:status' the caller
%% also put in the header list would otherwise be sent alongside it, and
%% two of one pseudo-header is a malformed response
%% (RFC 9114 Section 4.3.1).
with_status(Status, Headers) ->
    [
        {<<":status">>, integer_to_binary(Status)}
        | [KV || {Name, _} = KV <- Headers, Name =/= <<":status">>]
    ].

%% RFC 9110 Section 8.6: no Content-Length in a 1xx or 204, nor in a 2xx
%% to CONNECT; 304 and HEAD keep theirs.
outbound_response_headers(Status, _Method, Headers) when Status < 200; Status =:= 204 ->
    without_content_length(Headers);
outbound_response_headers(Status, <<"CONNECT">>, Headers) when Status < 300 ->
    without_content_length(Headers);
outbound_response_headers(_Status, _Method, Headers) ->
    Headers.

without_content_length(Headers) ->
    [H || {Name, _} = H <- Headers, Name =/= <<"content-length">>].

request_method(StreamId, Streams) ->
    case Streams of
        #{StreamId := #h3_stream{method = Method}} -> Method;
        _ -> undefined
    end.

%% A response that never carries content, so a Content-Length on it
%% describes what a GET would have returned rather than what is on the
%% wire (RFC 9110 Section 8.6 for HEAD, Section 6.4.1 for 204 and 304).
carries_no_content(#h3_stream{method = <<"HEAD">>}) ->
    true;
carries_no_content(#h3_stream{status = 204}) ->
    true;
carries_no_content(#h3_stream{status = 304}) ->
    true;
carries_no_content(_) ->
    false.

%% RFC 9114 Section 4.1.2: a message that ends with less content than its
%% Content-Length states is malformed, however it ends.
content_complete(#h3_stream{content_length = CL, body_received = Received} = Stream) when
    is_integer(CL), Received < CL
->
    carries_no_content(Stream);
content_complete(_Stream) ->
    true.

process_request_frames(StreamId, Data, Fin, Stream, State) ->
    case quic_h3_frame:decode_streaming(Data, Stream#h3_stream.data_remaining) of
        {data, <<>>, Remaining, Rest} when Remaining > 0 ->
            %% A DATA frame header with none of its payload yet.
            {ok, Rest, Stream#h3_stream{data_remaining = Remaining}, State};
        {data, Piece, Remaining, Rest} ->
            Stream0 = Stream#h3_stream{data_remaining = Remaining},
            PieceFin = Fin andalso Remaining =:= 0 andalso Rest =:= <<>>,
            process_request_frame(
                StreamId, {data, Piece}, PieceFin, Rest, Fin, Stream0, State
            );
        {ok, {unknown, ?H3_FRAME_WT_STREAM, _}, _Rest} when
            not (Stream#h3_stream.received =:= byte_size(Data) andalso
                ?IS_PEER_STREAM(StreamId, State))
        ->
            {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"WT_STREAM after stream start">>}};
        {ok, Frame, Rest} ->
            process_request_frame(
                StreamId, Frame, Fin andalso Rest =:= <<>>, Rest, Fin, Stream, State
            );
        %% RFC 9114 §7.2.8: HTTP/2 reserved frame types
        {error, {h2_reserved_frame, Type}} ->
            {error,
                {connection_error, ?H3_FRAME_UNEXPECTED,
                    iolist_to_binary(io_lib:format("reserved HTTP/2 frame type: 0x~.16B", [Type]))}};
        {error, {unexpected_frame, Type}} ->
            {error, unexpected_frame(Type)};
        %% RFC 9114 Section 7.2.5: a server receives no PUSH_PROMISE at all.
        {error, {frame_error, push_promise, _}} when State#state.role =:= server ->
            {error, unexpected_frame(?H3_FRAME_PUSH_PROMISE)};
        {error, {frame_error, FrameType, Reason}} ->
            %% Other frame errors use H3_FRAME_ERROR
            {error,
                {connection_error, ?H3_FRAME_ERROR,
                    iolist_to_binary(io_lib:format("malformed ~p: ~p", [FrameType, Reason]))}};
        {more, _} ->
            {ok, Data, Stream, State}
    end.

%% A frame of the control stream on a request or push stream (RFC 9114
%% Sections 7.2.3 to 7.2.7).
unexpected_frame(Type) ->
    {connection_error, ?H3_FRAME_UNEXPECTED,
        iolist_to_binary(io_lib:format("frame type 0x~.16B not allowed on this stream", [Type]))}.

process_request_frame(StreamId, Frame, FrameFin, Rest, Fin, Stream, State) ->
    case handle_request_frame(StreamId, Frame, FrameFin, Stream, State) of
        {ok, Stream1, State1} when is_map_key(StreamId, State1#state.blocked_streams) ->
            {blocked, Rest, Stream1, State1};
        {ok, Stream1, State1} ->
            process_request_frames(StreamId, Rest, Fin, Stream1, State1);
        {error, {stream_reset, SId, Code}} ->
            %% Stream-level error: reset it, and drop what else arrives on
            %% it, the rest of a DATA frame included.
            {Closed, State1} = fail_request_stream(SId, Code, Fin, Stream, State),
            {ok, <<>>, Closed, State1};
        {error, {stop_reading, SId}} ->
            {Closed, State1} = abandon_reading(SId, Fin, Stream, State),
            {ok, <<>>, Closed, State1};
        {error, Reason} ->
            {error, Reason}
    end.

%% A stream error: the stream is reset and, as on a cancel, reading is
%% aborted unless the peer's FIN has been seen (RFC 9000 Section 3.5). The
%% entry is then kept, marked reset, to swallow what arrives; after the
%% FIN nothing does, and store_stream/3 drops it.
fail_request_stream(StreamId, Code, Fin, Stream, State0) ->
    State = stop_request_handler(StreamId, {stream_reset, StreamId, Code}, State0),
    State1 = release_buffered(StreamId, reset_request_stream(StreamId, Code, State)),
    Reset = not Fin andalso stop_reading(StreamId, Code, Stream, State1),
    {Stream#h3_stream{state = closed, reset = Reset, data_remaining = 0}, State1}.

handle_request_frame(
    StreamId,
    {headers, HeaderBlock},
    Fin,
    #h3_stream{frame_state = expecting_headers} = Stream,
    #state{
        qpack_decoder = Decoder,
        owner = Owner,
        role = Role
    } = State
) ->
    %% Size check moved to after QPACK decode (RFC 9114 Section 4.2.2 checks decoded size)
    handle_headers_decode(StreamId, HeaderBlock, Fin, Stream, Decoder, Owner, Role, State);
%% RFC 9114 Section 4.1: DATA before HEADERS is a connection error.
handle_request_frame(
    _StreamId,
    {data, _Payload},
    _Fin,
    #h3_stream{frame_state = expecting_headers},
    _State
) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"DATA before HEADERS">>}};
%% RFC 9110 Sections 6.4.1 and 9.3.2: DATA with content on a HEAD, 204 or 304 is malformed.
handle_request_frame(
    StreamId,
    {data, Payload},
    _Fin,
    #h3_stream{frame_state = expecting_data, is_connect = false, method = Method, status = Status},
    #state{role = client}
) when
    Payload =/= <<>>, Method =:= <<"HEAD">>;
    Payload =/= <<>>, Status =:= 204;
    Payload =/= <<>>, Status =:= 304
->
    {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}};
%% DATA frame - validate content-length if present (RFC 9114 Section 4.1.2)
handle_request_frame(
    StreamId,
    {data, Payload},
    Fin,
    #h3_stream{frame_state = expecting_data, content_length = CL, body_received = Received} =
        Stream,
    State
) when CL =/= undefined ->
    NewReceived = Received + byte_size(Payload),
    case NewReceived > CL of
        true ->
            %% Body exceeds content-length - stream error
            {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}};
        false when Fin, NewReceived < CL ->
            case carries_no_content(Stream) of
                true ->
                    %% RFC 9110 Section 8.6: on a response to HEAD the
                    %% Content-Length states what a GET would have
                    %% returned, and 204 and 304 never carry content, so
                    %% an absent body is not a mismatch.
                    deliver_body(
                        StreamId,
                        Payload,
                        Fin,
                        Stream#h3_stream{body_received = NewReceived},
                        State
                    );
                false ->
                    %% Body shorter than content-length - stream error
                    {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}}
            end;
        false ->
            deliver_body(
                StreamId, Payload, Fin, Stream#h3_stream{body_received = NewReceived}, State
            )
    end;
%% DATA frame - no content-length.
handle_request_frame(
    StreamId,
    {data, Payload},
    Fin,
    #h3_stream{frame_state = expecting_data} = Stream,
    State
) ->
    Stream1 = Stream#h3_stream{
        body_received = Stream#h3_stream.body_received + byte_size(Payload)
    },
    deliver_body(StreamId, Payload, Fin, Stream1, State);
%% RFC 9114 §4.4: once a CONNECT tunnel is established, only DATA frames are
%% allowed on the stream; HEADERS (trailers too) or PUSH_PROMISE is a
%% connection error.
handle_request_frame(
    _StreamId,
    {headers, _HeaderBlock},
    _Fin,
    #h3_stream{frame_state = expecting_data, is_connect = true},
    _State
) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"HEADERS on a CONNECT tunnel">>}};
handle_request_frame(
    _StreamId,
    {push_promise, _, _},
    _Fin,
    #h3_stream{is_connect = true},
    _State
) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PUSH_PROMISE on a CONNECT tunnel">>}};
%% RFC 9114 Section 4.1: HEADERS after the header section are the trailer
%% section, whether or not the stream's FIN comes with them.
handle_request_frame(
    StreamId,
    {headers, HeaderBlock},
    Fin,
    #h3_stream{frame_state = expecting_data} = Stream,
    #state{qpack_decoder = Decoder, owner = Owner} = State
) ->
    case decode_field_section(HeaderBlock, Decoder, State) of
        {{error, field_section_too_large}, _Decoder1} ->
            %% Trailers over our limit cost only this request.
            {error, {stream_reset, StreamId, ?H3_EXCESSIVE_LOAD}};
        {{ok, Decoded}, Decoder1} ->
            Trailers = plain_fields(Decoded),
            %% RFC 9114 Section 4.1.2: validate trailers
            case content_complete(Stream) andalso validate_trailer_headers(Trailers, Stream) of
                false ->
                    {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}};
                ok ->
                    %% Send Section Acknowledgment for trailers
                    State1 = send_section_ack(StreamId, HeaderBlock, State#state{
                        qpack_decoder = Decoder1
                    }),
                    Stream1 = Stream#h3_stream{trailers = Trailers, frame_state = complete},
                    Owner ! {quic_h3, self(), {trailers, StreamId, Decoded}},
                    case Fin of
                        true ->
                            end_body_after_trailers(
                                StreamId, close_half(remote, Stream1), State1
                            );
                        false ->
                            {ok, Stream1, State1}
                    end;
                {error, _Reason} ->
                    {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}}
            end;
        {{blocked, RIC}, Decoder1} ->
            block_stream(StreamId, {RIC, HeaderBlock, Fin}, Stream, State#state{
                qpack_decoder = Decoder1
            });
        {{error, Reason}, _Decoder1} ->
            {error, {connection_error, ?H3_QPACK_DECOMPRESSION_FAILED, Reason}}
    end;
handle_request_frame(_StreamId, {settings, _}, _Fin, _Stream, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"SETTINGS on request stream">>}};
handle_request_frame(_StreamId, {goaway, _}, _Fin, _Stream, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"GOAWAY on request stream">>}};
handle_request_frame(_StreamId, {max_push_id, _}, _Fin, _Stream, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"MAX_PUSH_ID on request stream">>}};
handle_request_frame(_StreamId, {cancel_push, _}, _Fin, _Stream, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"CANCEL_PUSH on request stream">>}};
%% RFC 9218 Section 7.2: PRIORITY_UPDATE belongs on the client control stream.
handle_request_frame(_StreamId, {unknown, Type, _}, _Fin, _Stream, _State) when
    ?IS_PRIORITY_UPDATE(Type)
->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PRIORITY_UPDATE on request stream">>}};
handle_request_frame(_StreamId, {unknown, _Type, _Payload}, _Fin, Stream, State) ->
    %% Skip unknown frame types per RFC 9114 Section 7.2.8
    {ok, Stream, State};
%% RFC 9114 Section 4.1: HEADERS or DATA after the trailers is a connection
%% error; PUSH_PROMISE may still follow a response.
handle_request_frame(
    _StreamId, {Type, _}, _Fin, #h3_stream{frame_state = complete}, _State
) when Type =:= headers; Type =:= data ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"frame after trailers">>}};
%% Client receives PUSH_PROMISE on request stream - process it (RFC 9114 Section 7.2.5)
handle_request_frame(
    StreamId,
    {push_promise, PushId, HeaderBlock},
    _Fin,
    Stream,
    #state{role = client} = State
) ->
    handle_push_promise(StreamId, PushId, HeaderBlock, Stream, State);
%% Server should NEVER receive PUSH_PROMISE on request stream - error
handle_request_frame(_StreamId, {push_promise, _, _}, _Fin, _Stream, #state{role = server}) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PUSH_PROMISE on request stream">>}};
%% Any other frame out of sequence (RFC 9114 Section 4.1)
handle_request_frame(_StreamId, _Frame, _Fin, _Stream, _State) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"frame out of sequence">>}}.

%% Handle PUSH_PROMISE on request stream (client-side, RFC 9114 Section 7.2.5)
handle_push_promise(
    StreamId,
    PushId,
    HeaderBlock,
    Stream,
    #state{
        local_max_push_id = MaxPushId,
        promised_pushes = Promised,
        local_cancelled_pushes = Cancelled,
        qpack_decoder = Decoder,
        owner = Owner
    } = State
) ->
    %% Validate push ID bounds (duplicate handling happens after QPACK decode,
    %% since it requires the decompressed headers to compare).
    case validate_push_promise_id(PushId, MaxPushId) of
        ok ->
            decode_push_promise_headers(
                StreamId, PushId, HeaderBlock, Stream, Cancelled, Decoder, Owner, Promised, State
            );
        {error, Reason} ->
            {error, Reason}
    end.

decode_push_promise_headers(
    StreamId, PushId, HeaderBlock, Stream, Cancelled, Decoder, Owner, Promised, State
) ->
    case decode_field_section(HeaderBlock, Decoder, State) of
        {{ok, Decoded}, Decoder1} ->
            State1 = send_section_ack(StreamId, HeaderBlock, State#state{qpack_decoder = Decoder1}),
            validate_and_apply_push_promise(
                StreamId, PushId, Stream, Decoded, Cancelled, Owner, Promised, State1
            );
        {{error, field_section_too_large}, _Decoder1} ->
            {error,
                {connection_error, ?H3_EXCESSIVE_LOAD,
                    <<"PUSH_PROMISE field section exceeds limit">>}};
        {{blocked, RIC}, Decoder1} ->
            %% The request stream waits; the promise is read again later.
            block_stream(
                StreamId,
                {RIC, {push_promise, PushId, HeaderBlock}, false},
                Stream,
                State#state{qpack_decoder = Decoder1}
            );
        {{error, Reason}, _Decoder1} ->
            {error, {connection_error, ?H3_QPACK_DECOMPRESSION_FAILED, Reason}}
    end.

validate_and_apply_push_promise(
    StreamId, PushId, Stream, Headers, Cancelled, Owner, Promised, State
) ->
    case validate_promised_request_headers(plain_fields(Headers), State) of
        ok ->
            apply_push_promise(
                StreamId, PushId, Stream, Headers, Cancelled, Owner, Promised, State
            );
        {error, Reason} ->
            {error, {connection_error, ?H3_MESSAGE_ERROR, Reason}}
    end.

%% RFC 9114 §7.2.5 + §4.2 + §4.3.1: promised request headers MUST be a
%% well-formed request field section.
-spec validate_promised_request_headers([{binary(), binary()}], #state{}) ->
    ok | {error, binary()}.
validate_promised_request_headers(Headers, _State) ->
    try
        validate_field_names_and_values(Headers),
        check_duplicate_headers(Headers),
        case cacheable_promised_method(Headers) of
            ok -> ok;
            {error, _} -> throw({header_error, non_cacheable_method})
        end,
        Template = #h3_stream{id = 0, type = request, state = open, headers = Headers},
        Stream = do_update_stream_with_headers(Headers, Template, false),
        %% No extended CONNECT is promised (RFC 9220 Section 3).
        validate_request_headers(Stream, false),
        ok
    catch
        throw:{header_error, _} ->
            {error, <<"malformed PUSH_PROMISE headers">>}
    end.

apply_push_promise(StreamId, PushId, Stream, Headers, Cancelled, Owner, Promised, State) ->
    case validate_push_promise_duplicate(PushId, Headers, Promised) of
        ok ->
            store_push_promise(
                StreamId, PushId, Stream, Headers, Cancelled, Owner, Promised, State
            );
        duplicate_ok ->
            %% RFC 9114 §7.2.5: repeat with identical headers is allowed
            {ok, Stream, State};
        {error, Reason} ->
            {error, Reason}
    end.

store_push_promise(StreamId, PushId, Stream, Headers, Cancelled, Owner, Promised, State) ->
    State1 = bump_last_accepted_push_id(PushId, State),
    State2 =
        case sets:is_element(PushId, Cancelled) of
            true ->
                State1;
            false ->
                Promised1 = maps:put(PushId, {StreamId, Headers}, Promised),
                Owner ! {quic_h3, self(), {push_promise, PushId, StreamId, Headers}},
                State1#state{promised_pushes = Promised1}
        end,
    case replay_held_pushes(PushId, State2) of
        {ok, State3} -> {ok, Stream, State3};
        {error, _} = Error -> Error
    end.

%% The push streams that came before this promise, read in arrival order.
replay_held_pushes(PushId, #state{held_streams = Held} = State) when map_size(Held) > 0 ->
    Pending = {push_pending, quic_varint:encode(PushId)},
    Ids = [
        Id
     || {Id, Buffer} <- maps:to_list(State#state.uni_stream_buffers),
        Buffer =:= Pending,
        is_map_key(Id, Held)
    ],
    Data = in_arrival_order(maps:with(Ids, Held)),
    replay_held(Data, lists:foldl(fun drop_held_stream/2, State, Ids));
replay_held_pushes(_PushId, State) ->
    {ok, State}.

%% Maintain a monotonic watermark of the highest validated push ID so
%% client-sent GOAWAY does not under-report after promises drain.
bump_last_accepted_push_id(PushId, #state{last_accepted_push_id = undefined} = State) ->
    State#state{last_accepted_push_id = PushId};
bump_last_accepted_push_id(PushId, #state{last_accepted_push_id = Current} = State) when
    PushId > Current
->
    State#state{last_accepted_push_id = PushId};
bump_last_accepted_push_id(_PushId, State) ->
    State.

%% Validate PUSH_PROMISE push-ID bounds (RFC 9114 Section 7.2.5)
validate_push_promise_id(_PushId, MaxPushId) when MaxPushId =:= undefined ->
    {error, {connection_error, ?H3_ID_ERROR, <<"PUSH_PROMISE without MAX_PUSH_ID">>}};
validate_push_promise_id(PushId, MaxPushId) when PushId > MaxPushId ->
    {error, {connection_error, ?H3_ID_ERROR, <<"push ID exceeds MAX_PUSH_ID">>}};
validate_push_promise_id(_PushId, _MaxPushId) ->
    ok.

%% RFC 9114 Section 7.2.5: same push ID may be promised on multiple request
%% streams only if the decompressed headers are identical. Mismatched repeat
%% promises MUST be treated as H3_GENERAL_PROTOCOL_ERROR. Names and values
%% are compared, not the never-indexed mark.
validate_push_promise_duplicate(PushId, Headers, Promised) ->
    case maps:find(PushId, Promised) of
        error ->
            ok;
        {ok, {_StreamId, Stored}} ->
            case plain_fields(Stored) =:= plain_fields(Headers) of
                true ->
                    duplicate_ok;
                false ->
                    {error,
                        {connection_error, ?H3_GENERAL_PROTOCOL_ERROR,
                            <<"PUSH_PROMISE headers mismatch for repeated push ID">>}}
            end
    end.

%% RFC 9114 §4.2.2: what we advertised as SETTINGS_MAX_FIELD_SECTION_SIZE
%% bounds every field section we decode, enforced while decoding.
decode_field_section(HeaderBlock, Decoder, #state{local_max_field_section_size = Max}) ->
    quic_qpack:decode(HeaderBlock, Decoder, Max).

%% RFC 9204 Section 7.1.3: a field can carry the never-indexed mark, as
%% `{Name, Value, never_indexed}'. It is for the QPACK encoder and for
%% the owner of a connection opened with `qpack_never_indexed'; all the
%% rest reads the fields without it.
plain_fields(Fields) ->
    [plain_field(Field) || Field <- Fields].

plain_field({Name, Value, never_indexed}) -> {Name, Value};
plain_field(Field) -> Field.

%% Fields with the mark put back on those of Marked that carried it.
mark_fields(Fields, Marked) ->
    case [{Name, Value} || {Name, Value, never_indexed} <- Marked] of
        [] ->
            Fields;
        Sensitive ->
            [
                case lists:member(Field, Sensitive) of
                    true -> erlang:append_element(Field, never_indexed);
                    false -> Field
                end
             || Field <- Fields
            ]
    end.

%% Decode and process headers
handle_headers_decode(StreamId, HeaderBlock, Fin, Stream, Decoder, Owner, Role, State) ->
    case decode_field_section(HeaderBlock, Decoder, State) of
        {{ok, Headers}, Decoder1} ->
            State1 = send_section_ack(StreamId, HeaderBlock, State#state{
                qpack_decoder = Decoder1
            }),
            process_decoded_headers(StreamId, Headers, Fin, Stream, Owner, Role, State1);
        {{error, field_section_too_large}, _Decoder1} ->
            {error,
                {connection_error, ?H3_EXCESSIVE_LOAD,
                    <<"field section exceeds SETTINGS_MAX_FIELD_SECTION_SIZE">>}};
        {{blocked, RIC}, Decoder1} ->
            block_stream(StreamId, {RIC, HeaderBlock, Fin}, Stream, State#state{
                qpack_decoder = Decoder1
            });
        {{error, Reason}, _Decoder1} ->
            {error, {connection_error, ?H3_QPACK_DECOMPRESSION_FAILED, Reason}}
    end.

%% A field section waiting for encoder stream data, HEADERS or trailers.
%% RFC 9204 Section 2.1.2: one more blocked stream than we said we support
%% in SETTINGS_QPACK_BLOCKED_STREAMS is a connection error.
block_stream(StreamId, Entry, Stream, #state{blocked_streams = Blocked} = State) ->
    case map_size(Blocked) >= State#state.local_max_blocked_streams of
        true ->
            {error,
                {connection_error, ?H3_QPACK_DECOMPRESSION_FAILED,
                    <<"more blocked streams than SETTINGS_QPACK_BLOCKED_STREAMS">>}};
        false ->
            {ok, Stream, State#state{blocked_streams = Blocked#{StreamId => Entry}}}
    end.

%% The same for a push stream, HEADERS or trailers.
block_push_stream(StreamId, Entry, State) ->
    case block_stream(StreamId, Entry, undefined, State) of
        {ok, undefined, State1} -> {blocked, State1};
        {error, _} = Error -> Error
    end.

%% Process successfully decoded headers
process_decoded_headers(StreamId, Decoded, Fin, Stream, Owner, Role, State1) ->
    Headers = plain_fields(Decoded),
    case headers_with_content(update_stream_with_headers(Headers, Stream, Role, State1), Fin) of
        {ok, Stream1} ->
            case count_interim(Headers, Stream1, State1) of
                {ok, Stream2} ->
                    %% Apply RFC 9218 priority to underlying QUIC stream
                    apply_stream_priority(StreamId, Stream2, State1),
                    Stream3 = finalize_stream_state(Stream2, Fin, Role),
                    State2 = notify_headers_received(
                        StreamId, Decoded, Stream3, Owner, Role, State1
                    ),
                    end_body_with_headers(StreamId, Fin, Stream3, State2);
                too_large ->
                    {error, {stream_reset, StreamId, ?H3_EXCESSIVE_LOAD}}
            end;
        {error, {invalid_field, _Field, _Value}} ->
            %% Malformed header field - stream reset (RFC 9114 Section 4.1.2)
            {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}};
        {error, _Reason} ->
            %% Other header validation error - stream reset
            {error, {stream_reset, StreamId, ?H3_MESSAGE_ERROR}}
    end.

%% Interim responses carry no body to earn flow control credit with, so
%% what one request may bring of them is bounded on its own. One response
%% within our field section limit always fits.
count_interim(Headers, #h3_stream{status = Status, interim_size = Size0} = Stream, State) when
    is_integer(Status), Status < 200
->
    Size = Size0 + calculate_field_section_size(Headers),
    case Size =< max(?H3_MAX_INTERIM_SIZE, State#state.local_max_field_section_size) of
        true -> {ok, Stream#h3_stream{interim_size = Size}};
        false -> too_large
    end;
count_interim(_Headers, Stream, _State) ->
    {ok, Stream}.

%% HEADERS that end the stream leave no room for the content a
%% Content-Length promised.
headers_with_content({ok, Stream}, true) ->
    case content_complete(Stream) of
        true -> {ok, Stream};
        false -> {error, content_length_mismatch}
    end;
headers_with_content(Result, _Fin) ->
    Result.

%% RFC 9114 §4.1: the client may receive zero or more interim 1xx responses
%% before a single final response. Interim responses leave the stream in
%% expecting_headers so subsequent HEADERS frames are accepted as either
%% another interim or the final response.
finalize_stream_state(Stream, true, _Role) ->
    close_half(remote, Stream#h3_stream{frame_state = complete});
finalize_stream_state(#h3_stream{status = Status} = Stream, false, client) when
    is_integer(Status), Status >= 100, Status < 200
->
    %% RFC 9110 Section 15.2: a 1xx says nothing of the final response's content.
    Stream#h3_stream{frame_state = expecting_headers, content_length = undefined};
finalize_stream_state(Stream, false, _Role) ->
    Stream#h3_stream{frame_state = expecting_data}.

%% Notify owner and invoke handler for received headers
notify_headers_received(
    StreamId,
    Headers,
    Stream,
    _Owner,
    server,
    #state{defer_requests = true, settings_received = false, deferred_requests = Q} = State
) ->
    Req = {StreamId, Stream#h3_stream.method, Stream#h3_stream.path, Headers},
    State#state{deferred_requests = [Req | live_requests(Q, State)]};
notify_headers_received(StreamId, Headers, Stream, Owner, server, State) ->
    Req = {StreamId, Stream#h3_stream.method, Stream#h3_stream.path, Headers},
    dispatch_request(Owner, Req, Stream, State);
notify_headers_received(StreamId, Headers, Stream, Owner, client, State) ->
    Status = Stream#h3_stream.status,
    Owner ! {quic_h3, self(), {response, StreamId, Status, Headers}},
    State.

%% A response the client stopped before the request was dispatched needs no
%% handler: the owner is told of both, as when the STOP_SENDING comes later.
dispatch_request(Owner, {StreamId, _, _, _} = Req, #h3_stream{stopped = Code} = Stream, State) when
    Code =/= undefined
->
    Owner ! {quic_h3, self(), request_event(Req, Stream, State)},
    notify_stream(StreamId, {stop_sending, StreamId, Code}, State),
    State;
dispatch_request(Owner, {StreamId, Method, Path, Headers} = Req, Stream, State) ->
    Owner ! {quic_h3, self(), request_event(Req, Stream, State)},
    case invoke_handler(self(), StreamId, Method, Path, Headers) of
        Pid when is_pid(Pid) ->
            #state{request_handlers = Handlers, streams = Streams} = State,
            Known = maps:filter(fun(Id, _) -> is_map_key(Id, Streams) end, Handlers),
            State#state{request_handlers = Known#{StreamId => Pid}};
        ok ->
            State
    end.

request_event({StreamId, Method, Path, Headers}, Stream, #state{request_end_stream = true}) ->
    {request, StreamId, Method, Path, Headers, ended_without_body(Stream)};
request_event({StreamId, Method, Path, Headers}, _Stream, _State) ->
    {request, StreamId, Method, Path, Headers}.

%% The request is over and had neither content nor trailers. One that waited
%% for SETTINGS may have ended after its HEADERS.
ended_without_body(#h3_stream{state = StreamState, body_received = 0, trailers = []}) ->
    StreamState =:= half_closed_remote orelse StreamState =:= closed;
ended_without_body(_Stream) ->
    false.

%% RFC 9114 Section 4.1.1: a client cancels a request whose response is
%% no longer of interest, and a request this side reset for an error gets
%% no response either. Its handler is stopped unless a process, the
%% handler or one it handed the stream to, registered for the stream,
%% in which case that process was told.
stop_request_handler(StreamId, Reason, #state{request_handlers = Handlers} = State) ->
    case maps:take(StreamId, Handlers) of
        {Pid, Rest} ->
            case is_map_key(StreamId, State#state.stream_handlers) of
                true -> ok;
                false -> exit(Pid, {shutdown, Reason})
            end,
            State#state{request_handlers = Rest};
        error ->
            State
    end.

stop_request_handlers(#state{request_handlers = Handlers} = State) ->
    maps:fold(
        fun(StreamId, _Pid, S) ->
            case live_stream(StreamId, S#state.streams) of
                {ok, _} -> stop_request_handler(StreamId, connection_closed, S);
                error -> S
            end
        end,
        State,
        Handlers
    ).

%% In arrival order, skipping streams reset or ended meanwhile.
dispatch_deferred_requests(#state{deferred_requests = []} = State) ->
    State;
dispatch_deferred_requests(#state{deferred_requests = Q, owner = Owner} = State) ->
    lists:foldl(
        fun({StreamId, _, _, _} = Req, S) ->
            dispatch_request(Owner, Req, map_get(StreamId, S#state.streams), S)
        end,
        State#state{deferred_requests = []},
        lists:reverse(live_requests(Q, State))
    ).

live_requests(Q, #state{streams = Streams}) ->
    [Req || {StreamId, _, _, _} = Req <- Q, live_stream(StreamId, Streams) =/= error].

%% WebTransport draft-17 §7.1: stream headers depend on the draft the
%% client's SETTINGS select, so the streams wait for them. A push stream
%% waits the same way for its PUSH_PROMISE.
hold_stream_data(StreamId, Data, Fin, State) ->
    #state{held_streams = Held, held_seq = Last, held_bytes = Bytes} = State,
    case Bytes + charge(Data) > State#state.max_buffered_body of
        true ->
            {error, {connection_error, ?H3_EXCESSIVE_LOAD, <<"held stream data over the limit">>},
                State};
        false ->
            Seq = Last + 1,
            Chunks = [{Seq, Data, Fin} | maps:get(StreamId, Held, [])],
            {ok, State#state{
                held_streams = Held#{StreamId => Chunks},
                held_seq = Seq,
                held_bytes = Bytes + charge(Data)
            }}
    end.

replay_held_streams(#state{held_streams = Held} = State) ->
    replay_held(in_arrival_order(Held), State#state{held_streams = #{}, held_bytes = 0}).

in_arrival_order(Held) ->
    Chunks = [{Seq, Id, Data, Fin} || {Id, L} <- maps:to_list(Held), {Seq, Data, Fin} <- L],
    [{Id, Data, Fin} || {_Seq, Id, Data, Fin} <- lists:keysort(1, Chunks)].

replay_held([], State) ->
    {ok, State};
replay_held([{StreamId, Data, Fin} | Rest], State) ->
    case handle_stream_data(StreamId, Data, Fin, State) of
        {ok, State1} -> replay_held(Rest, State1);
        {error, Reason, _State1} -> {error, Reason}
    end.

%% A held stream the peer resets is dropped before anyone saw it.
drop_held_stream(StreamId, #state{held_streams = Held, held_bytes = Bytes} = State) ->
    case maps:take(StreamId, Held) of
        {Chunks, Rest} ->
            Dropped = lists:sum([charge(Data) || {_Seq, Data, _Fin} <- Chunks]),
            State#state{held_streams = Rest, held_bytes = Bytes - Dropped};
        error ->
            State
    end.

%% HEADERS carrying the FIN end the body as well (a GET, HEAD, 204 or
%% 304), so the reader gets the same empty fin-marked delivery a bare FIN
%% brings, unless that is the owner and the request event told it already.
end_body_with_headers(StreamId, true, Stream, #state{request_end_stream = Told} = State) ->
    case Told andalso body_reader(StreamId, State) =:= {ok, State#state.owner} of
        true -> {ok, finish_on_fin(Stream, true), State};
        false -> deliver_body(StreamId, <<>>, true, Stream, State)
    end;
end_body_with_headers(_StreamId, false, Stream, State) ->
    {ok, Stream, State}.

%% The owner hears the trailers; a server handler reading the body does
%% not, so it is told the body ended.
end_body_after_trailers(StreamId, Stream, #state{role = server} = State) ->
    deliver_body(StreamId, <<>>, true, Stream, State);
end_body_after_trailers(_StreamId, Stream, State) ->
    {ok, Stream, State}.

%% Update stream with headers, validating pseudo-headers and parsing values safely
%% Returns {ok, Stream} | {error, Reason}
update_stream_with_headers(Headers, Stream, Role, State) ->
    try
        %% RFC 9114 Section 4.2: validate field names/values for malformed messages
        validate_field_names_and_values(Headers),
        %% RFC 9110 Section 5.3: only pseudo-headers must be unique
        check_duplicate_headers(Headers),
        Stream1 = do_update_stream_with_headers(
            Headers, Stream#h3_stream{headers = Headers}, false
        ),
        %% Validate pseudo-headers based on role
        case Role of
            server ->
                validate_request_headers(Stream1, State#state.local_connect_enabled),
                {ok, Stream1};
            client ->
                validate_response_headers(Stream1, Headers),
                {ok, ignore_tunnel_length(Stream1)}
        end
    catch
        throw:{header_error, Reason} -> {error, Reason}
    end.

%% RFC 9110 Section 9.3.6: a client ignores Content-Length in a 2xx to CONNECT.
ignore_tunnel_length(#h3_stream{is_connect = true, status = S} = Stream) when
    is_integer(S), S >= 200, S < 300
->
    Stream#h3_stream{content_length = undefined};
ignore_tunnel_length(Stream) ->
    Stream.

%% RFC 9114 Section 4.2 / RFC 9110 Section 5.1: validate field names and values.
%% Detect uppercase names, invalid characters, and reject connection-specific
%% fields that are disallowed in HTTP/3.
validate_field_names_and_values(Headers) ->
    lists:foreach(fun validate_field/1, Headers).

validate_field({Name, Value}) ->
    validate_field_name(Name),
    validate_field_value(Name, Value),
    validate_forbidden_field(Name, Value).

%% Field names: must be lowercase tchar (RFC 9114 §4.2, RFC 7230 §3.2.6).
%% Pseudo-headers (leading ":") use the same char class after the colon.
validate_field_name(<<>>) ->
    throw({header_error, {invalid_field, <<>>, <<>>}});
validate_field_name(<<$:, Rest/binary>>) ->
    validate_field_name_chars(Rest, <<":", Rest/binary>>);
validate_field_name(Name) ->
    validate_field_name_chars(Name, Name).

%% The char class is inlined as clause guards so each byte is a single
%% (tail-recursive) call rather than a call plus a separate predicate;
%% the common lowercase-letter case matches the first guard immediately.
%% tchar per RFC 7230 §3.2.6, restricted to lowercase letters.
validate_field_name_chars(<<>>, Full) ->
    %% empty after ":" is invalid
    case Full of
        <<":">> -> throw({header_error, {invalid_field, Full, <<>>}});
        _ -> ok
    end;
validate_field_name_chars(<<C, Rest/binary>>, Full) when C >= $a, C =< $z ->
    validate_field_name_chars(Rest, Full);
validate_field_name_chars(<<C, Rest/binary>>, Full) when C >= $0, C =< $9 ->
    validate_field_name_chars(Rest, Full);
validate_field_name_chars(<<C, Rest/binary>>, Full) when
    C =:= $!;
    C =:= $#;
    C =:= $$;
    C =:= $%;
    C =:= $&;
    C =:= $';
    C =:= $*;
    C =:= $+;
    C =:= $-;
    C =:= $.;
    C =:= $^;
    C =:= $_;
    C =:= $`;
    C =:= $|;
    C =:= $~
->
    validate_field_name_chars(Rest, Full);
validate_field_name_chars(<<_, _/binary>>, Full) ->
    throw({header_error, {invalid_field, Full, <<>>}}).

%% Field values: VCHAR / SP / HTAB / obs-text, no leading/trailing whitespace,
%% no CR/LF/NUL (RFC 9110 §5.5).
validate_field_value(Name, Value) ->
    case Value of
        <<>> ->
            ok;
        <<C, _/binary>> when C =:= $\s; C =:= $\t ->
            throw({header_error, {invalid_field, Name, Value}});
        _ ->
            Last = binary:last(Value),
            case Last of
                $\s -> throw({header_error, {invalid_field, Name, Value}});
                $\t -> throw({header_error, {invalid_field, Name, Value}});
                _ -> ok
            end,
            validate_field_value_chars(Value, Name)
    end.

%% Char class inlined as clause guards (see validate_field_name_chars/2).
validate_field_value_chars(<<>>, _Name) ->
    ok;
validate_field_value_chars(<<C, Rest/binary>>, Name) when C >= 16#21, C =< 16#7E ->
    validate_field_value_chars(Rest, Name);
validate_field_value_chars(<<C, Rest/binary>>, Name) when C >= 16#80, C =< 16#FF ->
    validate_field_value_chars(Rest, Name);
validate_field_value_chars(<<C, Rest/binary>>, Name) when C =:= $\s; C =:= $\t ->
    validate_field_value_chars(Rest, Name);
validate_field_value_chars(<<C, _/binary>>, Name) ->
    throw({header_error, {invalid_field, Name, <<C>>}}).

%% RFC 9114 §4.2: connection-specific fields MUST NOT appear in HTTP/3.
%% te is allowed only with value "trailers".
validate_forbidden_field(<<"connection">>, _) ->
    throw({header_error, {invalid_field, <<"connection">>, <<>>}});
validate_forbidden_field(<<"keep-alive">>, _) ->
    throw({header_error, {invalid_field, <<"keep-alive">>, <<>>}});
validate_forbidden_field(<<"proxy-connection">>, _) ->
    throw({header_error, {invalid_field, <<"proxy-connection">>, <<>>}});
validate_forbidden_field(<<"upgrade">>, _) ->
    throw({header_error, {invalid_field, <<"upgrade">>, <<>>}});
validate_forbidden_field(<<"transfer-encoding">>, _) ->
    throw({header_error, {invalid_field, <<"transfer-encoding">>, <<>>}});
validate_forbidden_field(<<"te">>, Value) when Value =/= <<"trailers">> ->
    throw({header_error, {invalid_field, <<"te">>, Value}});
validate_forbidden_field(_, _) ->
    ok.

%% RFC 9114 §4.3: pseudo-headers MUST NOT be duplicated. Regular fields MAY
%% repeat (per RFC 9110 §5.2-§5.3, list-based fields are legal to combine).
check_duplicate_headers(Headers) ->
    check_duplicate_headers(Headers, #{}).

check_duplicate_headers([], _Seen) ->
    ok;
check_duplicate_headers([{<<$:, _/binary>> = Name, _Value} | Rest], Seen) ->
    case maps:is_key(Name, Seen) of
        true -> throw({header_error, {duplicate_header, Name}});
        false -> check_duplicate_headers(Rest, Seen#{Name => true})
    end;
check_duplicate_headers([{_Name, _Value} | Rest], Seen) ->
    check_duplicate_headers(Rest, Seen).

%% SeenRegular tracks whether we've seen non-pseudo headers (for ordering check)
do_update_stream_with_headers([], Stream, _SeenRegular) ->
    Stream;
%% Pseudo-header after regular header - RFC 9114 Section 4.3
do_update_stream_with_headers([{<<$:, _/binary>>, _} | _], _Stream, true) ->
    throw({header_error, pseudo_header_after_regular});
do_update_stream_with_headers([{<<":method">>, Value} | Rest], Stream, _SeenRegular) ->
    validate_method_value(Value),
    IsConnect = (Value =:= <<"CONNECT">>),
    do_update_stream_with_headers(
        Rest, Stream#h3_stream{method = Value, is_connect = IsConnect}, false
    );
do_update_stream_with_headers([{<<":path">>, Value} | Rest], Stream, _SeenRegular) ->
    do_update_stream_with_headers(Rest, Stream#h3_stream{path = Value}, false);
do_update_stream_with_headers([{<<":scheme">>, Value} | Rest], Stream, _SeenRegular) ->
    do_update_stream_with_headers(Rest, Stream#h3_stream{scheme = Value}, false);
do_update_stream_with_headers([{<<":authority">>, Value} | Rest], Stream, _SeenRegular) ->
    do_update_stream_with_headers(Rest, Stream#h3_stream{authority = Value}, false);
do_update_stream_with_headers([{<<":protocol">>, Value} | Rest], Stream, _SeenRegular) ->
    do_update_stream_with_headers(Rest, Stream#h3_stream{protocol = Value}, false);
do_update_stream_with_headers([{<<":status">>, Value} | Rest], Stream, _SeenRegular) ->
    Status = safe_binary_to_integer(Value, <<":status">>),
    do_update_stream_with_headers(Rest, Stream#h3_stream{status = Status}, false);
do_update_stream_with_headers([{<<"content-length">>, Value} | Rest], Stream, _SeenRegular) ->
    CL = safe_binary_to_integer(Value, <<"content-length">>),
    case Stream#h3_stream.content_length of
        undefined ->
            do_update_stream_with_headers(Rest, Stream#h3_stream{content_length = CL}, true);
        CL ->
            %% RFC 9110 §8.6: multiple Content-Length fields are allowed only
            %% when all values are identical; otherwise the message is invalid.
            do_update_stream_with_headers(Rest, Stream, true);
        _Other ->
            throw({header_error, {invalid_field, <<"content-length">>, Value}})
    end;
do_update_stream_with_headers([{<<"priority">>, Value} | Rest], Stream, _SeenRegular) ->
    %% RFC 9218 Extensible Priorities: parse "u=N, i" format
    {Urgency, Incremental} = parse_priority_header(Value),
    do_update_stream_with_headers(
        Rest, Stream#h3_stream{urgency = Urgency, incremental = Incremental}, true
    );
%% RFC 9114 §4.3: any pseudo-header other than the ones defined above is
%% undefined and makes the message malformed. (A known pseudo-header after
%% a regular field is already rejected above.)
do_update_stream_with_headers([{<<$:, _/binary>> = Name, _} | _], _Stream, _SeenRegular) ->
    throw({header_error, {invalid_pseudo_header, Name}});
do_update_stream_with_headers([_ | Rest], Stream, _SeenRegular) ->
    do_update_stream_with_headers(Rest, Stream, true).

%% Validate request pseudo-headers (RFC 9114 Section 4.3.1). ConnectEnabled
%% says whether the receiver of the request sent SETTINGS_ENABLE_CONNECT_PROTOCOL
%% (RFC 8441 Section 3): ours for a request received, the peer's for one sent.
%% RFC 9114 §4.3.1: request MUST NOT contain response pseudo-headers (e.g. :status).
validate_request_headers(#h3_stream{status = Status}, _ConnectEnabled) when Status =/= undefined ->
    throw({header_error, {prohibited_pseudo_header, <<":status">>}});
validate_request_headers(#h3_stream{method = undefined}, _ConnectEnabled) ->
    throw({header_error, {missing_pseudo_header, <<":method">>}});
%% RFC 9220 extended CONNECT: :method=CONNECT + :protocol requires
%% SETTINGS_ENABLE_CONNECT_PROTOCOL=1 from the receiver and includes
%% :scheme/:path/:authority (the opposite of plain CONNECT).
validate_request_headers(
    #h3_stream{method = <<"CONNECT">>, protocol = Protocol},
    false
) when Protocol =/= undefined ->
    throw({header_error, extended_connect_not_enabled});
validate_request_headers(
    #h3_stream{
        method = <<"CONNECT">>,
        protocol = Protocol,
        scheme = Scheme,
        path = Path,
        authority = Authority
    } = Stream,
    _State
) when
    Protocol =/= undefined
->
    case {Scheme, Path, Authority} of
        {undefined, _, _} ->
            throw({header_error, {missing_pseudo_header, <<":scheme">>}});
        {_, undefined, _} ->
            throw({header_error, {missing_pseudo_header, <<":path">>}});
        {_, <<>>, _} ->
            throw({header_error, {invalid_pseudo_header, <<":path">>, empty}});
        {_, _, undefined} ->
            throw({header_error, {missing_pseudo_header, <<":authority">>}});
        _ ->
            check_no_whitespace(<<":path">>, Path),
            validate_authority_and_host(Stream),
            ok
    end;
%% Plain CONNECT (RFC 9114 Section 4.4): no scheme/path/protocol; authority
%% required. It needs no setting: RFC 8441 Section 3 gates only :protocol.
validate_request_headers(#h3_stream{method = <<"CONNECT">>, scheme = Scheme}, _ConnectEnabled) when
    Scheme =/= undefined
->
    throw({header_error, {invalid_connect, scheme_present}});
validate_request_headers(#h3_stream{method = <<"CONNECT">>, path = Path}, _ConnectEnabled) when
    Path =/= undefined
->
    throw({header_error, {invalid_connect, path_present}});
validate_request_headers(
    #h3_stream{method = <<"CONNECT">>, authority = undefined}, _ConnectEnabled
) ->
    throw({header_error, {missing_pseudo_header, <<":authority">>}});
validate_request_headers(#h3_stream{method = <<"CONNECT">>} = Stream, _ConnectEnabled) ->
    validate_authority_and_host(Stream);
%% Non-CONNECT must not carry :protocol (RFC 9220).
validate_request_headers(#h3_stream{protocol = Protocol}, _ConnectEnabled) when
    Protocol =/= undefined
->
    throw({header_error, {invalid_field, <<":protocol">>, Protocol}});
%% Non-CONNECT requests
validate_request_headers(#h3_stream{scheme = undefined}, _ConnectEnabled) ->
    throw({header_error, {missing_pseudo_header, <<":scheme">>}});
validate_request_headers(#h3_stream{path = undefined}, _ConnectEnabled) ->
    throw({header_error, {missing_pseudo_header, <<":path">>}});
validate_request_headers(#h3_stream{path = <<>>}, _ConnectEnabled) ->
    throw({header_error, {invalid_pseudo_header, <<":path">>, empty}});
%% RFC 9114 §4.3.1 / RFC 9110 §7.2: non-CONNECT requests need an authority,
%% provided by either :authority or Host. When both are present, they must
%% match.
validate_request_headers(#h3_stream{method = Method} = Stream, _ConnectEnabled) when
    Method =/= <<"CONNECT">>
->
    validate_scheme_value(Stream#h3_stream.scheme),
    validate_path_form(Method, Stream#h3_stream.path),
    validate_authority_and_host(Stream),
    ok;
validate_request_headers(_, _ConnectEnabled) ->
    ok.

%% RFC 9110 §9.1: method = token.
validate_method_value(Method) ->
    case token_chars_ok(Method) of
        true when Method =/= <<>> -> ok;
        _ -> throw({header_error, {invalid_field, <<":method">>, Method}})
    end.

token_chars_ok(<<C, Rest/binary>>) when
    C >= $A, C =< $Z;
    C >= $a, C =< $z;
    C >= $0, C =< $9;
    C >= $#, C =< $';
    C >= $^, C =< $`;
    C =:= $!;
    C =:= $*;
    C =:= $+;
    C =:= $-;
    C =:= $.;
    C =:= $|;
    C =:= $~
->
    token_chars_ok(Rest);
token_chars_ok(Rest) ->
    Rest =:= <<>>.

%% A space or a tab in one of these would split a request line. The rest of
%% the RFC 3986 syntax is not checked. Other control characters are not
%% valid in any field value and are refused already.
check_no_whitespace(Name, Value) ->
    case binary:match(Value, [<<" ">>, <<"\t">>]) of
        nomatch -> ok;
        _ -> throw({header_error, {invalid_field, Name, Value}})
    end.

%% RFC 9110 §4.2 / RFC 3986 §3.1: scheme must be ALPHA *(ALPHA / DIGIT / "+" /
%% "-" / "."), HTTP/3 mandates lowercase. We require at least one lowercase
%% letter and no other characters. Caller has already ensured Scheme is a
%% non-undefined binary.
validate_scheme_value(<<>>) ->
    throw({header_error, {invalid_field, <<":scheme">>, <<>>}});
validate_scheme_value(<<C, _/binary>> = Scheme) when C >= $a, C =< $z ->
    case scheme_chars_ok(Scheme) of
        true -> ok;
        false -> throw({header_error, {invalid_field, <<":scheme">>, Scheme}})
    end;
validate_scheme_value(Scheme) ->
    throw({header_error, {invalid_field, <<":scheme">>, Scheme}}).

scheme_chars_ok(<<>>) ->
    true;
scheme_chars_ok(<<C, Rest/binary>>) when
    (C >= $a andalso C =< $z) orelse
        (C >= $0 andalso C =< $9) orelse
        C =:= $+ orelse C =:= $- orelse C =:= $.
->
    scheme_chars_ok(Rest);
scheme_chars_ok(_) ->
    false.

%% RFC 9114 §4.3.1: for OPTIONS, :path may be "*". Otherwise it MUST be
%% origin-form (start with "/"). Absolute URI (scheme://...) is forbidden.
%% Caller has already ensured Path is a non-undefined, non-empty binary.
validate_path_form(<<"OPTIONS">>, <<"*">>) ->
    ok;
validate_path_form(_Method, <<$/, _/binary>> = Path) ->
    check_no_whitespace(<<":path">>, Path);
validate_path_form(_Method, Path) ->
    throw({header_error, {invalid_field, <<":path">>, Path}}).

validate_authority_and_host(#h3_stream{authority = Authority, headers = Headers}) ->
    Hosts = [Value || {<<"host">>, Value} <- Headers],
    check_authority_value(Authority),
    lists:foreach(fun check_host_value/1, Hosts),
    case {Authority, Hosts} of
        {undefined, []} ->
            throw({header_error, {missing_pseudo_header, <<":authority">>}});
        {undefined, [Host | Rest]} ->
            check_same_host(Host, Rest);
        {_, _} ->
            check_same_host(Authority, Hosts)
    end.

%% RFC 9114 §4.3.1: :authority and Host MUST contain the same value, which
%% several Host fields cannot do unless they are equal too.
check_same_host(Host, Hosts) ->
    case [Other || Other <- Hosts, Other =/= Host] of
        [] -> ok;
        [Other | _] -> throw({header_error, {invalid_field, <<"host">>, Other}})
    end.

%% RFC 9114 §4.3.1 / RFC 9110 §7.2: :authority, when present, MUST NOT be empty
%% and MUST NOT contain userinfo ("user@host"-style) for http/https URIs.
check_authority_value(undefined) ->
    ok;
check_authority_value(<<>>) ->
    throw({header_error, {invalid_field, <<":authority">>, <<>>}});
check_authority_value(Value) ->
    case binary:match(Value, <<"@">>) of
        nomatch -> check_no_whitespace(<<":authority">>, Value);
        _ -> throw({header_error, {invalid_field, <<":authority">>, Value}})
    end.

check_host_value(<<>>) ->
    throw({header_error, {invalid_field, <<"host">>, <<>>}});
check_host_value(Value) ->
    check_no_whitespace(<<"host">>, Value).

%% Validate response pseudo-headers (client receiving responses - RFC 9114 §4.3.2).
%% Rejects request pseudo-headers in responses, requires :status in 100..599.
validate_response_headers(#h3_stream{status = undefined}, _Headers) ->
    throw({header_error, {missing_pseudo_header, <<":status">>}});
validate_response_headers(#h3_stream{status = Status}, _Headers) when
    Status < 100; Status > 599
->
    throw({header_error, {invalid_field, <<":status">>, integer_to_binary(Status)}});
validate_response_headers(#h3_stream{status = 101}, _Headers) ->
    %% RFC 9114 Section 4.5: HTTP/3 has no 101 (Switching Protocols).
    throw({header_error, {invalid_field, <<":status">>, <<"101">>}});
validate_response_headers(_Stream, Headers) ->
    case response_has_request_pseudo(Headers) of
        {true, Name} -> throw({header_error, {invalid_field, Name, <<>>}});
        false -> ok
    end.

response_has_request_pseudo([]) ->
    false;
response_has_request_pseudo([{<<":method">>, _} | _]) ->
    {true, <<":method">>};
response_has_request_pseudo([{<<":scheme">>, _} | _]) ->
    {true, <<":scheme">>};
response_has_request_pseudo([{<<":path">>, _} | _]) ->
    {true, <<":path">>};
response_has_request_pseudo([{<<":authority">>, _} | _]) ->
    {true, <<":authority">>};
response_has_request_pseudo([{<<":protocol">>, _} | _]) ->
    {true, <<":protocol">>};
response_has_request_pseudo([_ | Rest]) ->
    response_has_request_pseudo(Rest).

%% Digits only: RFC 9110 Section 8.6 has Content-Length = 1*DIGIT and
%% Section 15 a three-digit status code, where binary_to_integer/1 would
%% take a sign.
safe_binary_to_integer(Bin, FieldName) ->
    case Bin =/= <<>> andalso all_digits(Bin) of
        true -> binary_to_integer(Bin);
        false -> throw({header_error, {invalid_field, FieldName, Bin}})
    end.

all_digits(<<C, Rest/binary>>) when C >= $0, C =< $9 -> all_digits(Rest);
all_digits(<<>>) -> true;
all_digits(_) -> false.

%% Validate trailer headers (RFC 9114 Section 4.1.2)
%% Trailers MUST NOT contain pseudo-headers or duplicate Content-Length
validate_trailer_headers(Trailers, Stream) ->
    %% RFC 9114 §4.1.2: trailers MUST NOT contain pseudo-headers nor any
    %% connection-specific fields. Reuse the malformed-message validators
    %% so the rules are symmetric with regular header sections.
    try
        validate_field_names_and_values(Trailers),
        case has_pseudo_header(Trailers) of
            true -> throw({header_error, pseudo_header_in_trailer});
            false -> ok
        end,
        validate_trailer_content_length(Trailers, Stream)
    catch
        throw:{header_error, Reason} -> {error, Reason}
    end.

%% Check if headers contain any pseudo-headers
has_pseudo_header([]) ->
    false;
has_pseudo_header([{<<$:, _/binary>>, _} | _]) ->
    true;
has_pseudo_header([_ | Rest]) ->
    has_pseudo_header(Rest).

%% If Content-Length was in headers, it must not be in trailers
validate_trailer_content_length(Trailers, #h3_stream{content_length = CL}) when CL =/= undefined ->
    case lists:keyfind(<<"content-length">>, 1, Trailers) of
        false -> ok;
        _ -> {error, duplicate_content_length_in_trailer}
    end;
validate_trailer_content_length(_, _) ->
    ok.

%% Calculate field section size per RFC 9110 Section 5.2
%% Size = sum of (name length + value length + 32) for each field
calculate_field_section_size(Headers) ->
    lists:foldl(
        fun({Name, Value}, Acc) ->
            Acc + byte_size(Name) + byte_size(Value) + 32
        end,
        0,
        Headers
    ).

%% RFC 9114 Section 4.2.2: Validate outbound headers against peer's limit
-spec validate_outbound_headers([{binary(), binary()}], #state{}) -> ok | {error, term()}.
validate_outbound_headers(Headers, #state{peer_max_field_section_size = MaxSize}) ->
    Size = calculate_field_section_size(Headers),
    case Size > MaxSize of
        true ->
            {error, {header_error, field_section_too_large}};
        false ->
            ok
    end.

%% Parse RFC 9218 Priority header field value
%% Format: "u=N" or "u=N, i" where N is urgency 0-7, i means incremental
%% Examples: "u=3", "u=0, i", "u=7"
%% Returns {Urgency, Incremental} with defaults {3, false}
parse_priority_header(Value) ->
    parse_priority_params(binary:split(Value, <<",">>, [global, trim_all]), 3, false).

parse_priority_params([], Urgency, Incremental) ->
    {Urgency, Incremental};
parse_priority_params([Param | Rest], Urgency, Incremental) ->
    case trim_ows(Param) of
        <<"u=", UBin/binary>> ->
            try binary_to_integer(UBin) of
                U when is_integer(U), U >= 0, U =< 7 ->
                    parse_priority_params(Rest, U, Incremental);
                _ ->
                    %% Invalid urgency - use default
                    parse_priority_params(Rest, Urgency, Incremental)
            catch
                _:_ ->
                    %% Not an integer - use default
                    parse_priority_params(Rest, Urgency, Incremental)
            end;
        <<"i">> ->
            parse_priority_params(Rest, Urgency, true);
        <<"i=?1">> ->
            parse_priority_params(Rest, Urgency, true);
        <<"i=?0">> ->
            parse_priority_params(Rest, Urgency, false);
        _ ->
            %% Unknown parameter - ignore per RFC 9218
            parse_priority_params(Rest, Urgency, Incremental)
    end.

%% RFC 9110 Section 5.6.3 whitespace. The peer's bytes need not be UTF-8,
%% which string:trim/1 fails on.
trim_ows(<<C, Rest/binary>>) when C =:= $\s; C =:= $\t ->
    trim_ows(Rest);
trim_ows(Bin) ->
    trim_trailing_ows(Bin, byte_size(Bin)).

trim_trailing_ows(Bin, Size) when Size > 0 ->
    case binary:at(Bin, Size - 1) of
        C when C =:= $\s; C =:= $\t -> trim_trailing_ows(Bin, Size - 1);
        _ -> binary:part(Bin, 0, Size)
    end;
trim_trailing_ows(_Bin, 0) ->
    <<>>.

-ifdef(TEST).
%% Legacy test entry point; production code always has the error code.
handle_stream_closed(StreamId, State) ->
    handle_stream_closed(StreamId, 0, undefined, State).

handle_stream_closed(StreamId, ErrorCode, State) ->
    handle_stream_closed(StreamId, ErrorCode, undefined, State).
-endif.

handle_stream_closed(
    StreamId,
    ErrorCode,
    FinalSize,
    #state{
        streams = Streams,
        stream_buffers = Buffers,
        uni_stream_buffers = UniBuffers,
        discarded_uni_streams = Discarded,
        claimed_uni_streams = ClaimedUni,
        claimed_bidi_streams = ClaimedBidi,
        bidi_type_buffers = BidiBuffers,
        owner = Owner
    } = State
) ->
    case is_critical_stream(StreamId, State) of
        {true, Type} ->
            %% Peer closed a critical stream - connection error (RFC 9114 Section 6.2.1)
            {error,
                {connection_error, ?H3_CLOSED_CRITICAL_STREAM,
                    iolist_to_binary(io_lib:format("~p stream closed", [Type]))}};
        false ->
            case claimed_stream_direction(StreamId, State) of
                {ok, Direction} ->
                    Event = claimed_close_event(
                        Direction, StreamId, ErrorCode, FinalSize, State
                    ),
                    Owner ! {quic_h3, self(), Event};
                error ->
                    ok
            end,
            %% RFC 9114 Section 4.1.1: server-side request stream that ends
            %% before a complete request is received MUST be reset with
            %% H3_REQUEST_INCOMPLETE.
            State0 = maybe_reset_incomplete_request(StreamId, State),
            State1 = maybe_send_stream_cancel(StreamId, State0),
            State2 = release_buffered(StreamId, State1),
            {ok, State2#state{
                streams = maps:remove(StreamId, Streams),
                stream_buffers = maps:remove(StreamId, Buffers),
                uni_stream_buffers = maps:remove(StreamId, UniBuffers),
                discarded_uni_streams = sets:del_element(StreamId, Discarded),
                claimed_uni_streams = maps:remove(StreamId, ClaimedUni),
                claimed_bidi_streams = maps:remove(StreamId, ClaimedBidi),
                bidi_type_buffers = maps:remove(StreamId, BidiBuffers),
                unread_streams = maps:remove(StreamId, State2#state.unread_streams),
                ending_claims = maps:remove(StreamId, State2#state.ending_claims)
            }}
    end.

%% WebTransport draft-17 Section 5.4: the session counts a reset stream's
%% final size against WT_MAX_DATA, so an owner that asked for it gets it.
claimed_close_event(Direction, StreamId, ErrorCode, FinalSize, #state{reset_final_size = true}) when
    is_integer(FinalSize)
->
    {stream_type_reset, Direction, StreamId, ErrorCode, FinalSize};
claimed_close_event(Direction, StreamId, 0, _FinalSize, _State) ->
    {stream_type_closed, Direction, StreamId};
claimed_close_event(Direction, StreamId, ErrorCode, _FinalSize, _State) ->
    {stream_type_reset, Direction, StreamId, ErrorCode}.

%% Only reached from handle_peer_reset/4, which reports the stream with
%% the peer's code once this returns, so this tells the peer and nobody
%% else. Reporting here as well would give the application two events for
%% one dead stream.
maybe_reset_incomplete_request(StreamId, #state{role = server, quic_conn = QuicConn} = State) when
    StreamId rem 4 =:= 0
->
    case maps:find(StreamId, State#state.streams) of
        {ok, #h3_stream{frame_state = complete}} ->
            State;
        {ok, #h3_stream{reset = true}} ->
            State;
        {ok, #h3_stream{state = half_closed_local}} ->
            %% RFC 9114 Section 4.1.1: a complete response may precede the
            %% end of the request; a reset would abandon its unacked bytes.
            State;
        {ok, _Incomplete} ->
            quic:reset_stream(QuicConn, StreamId, ?H3_REQUEST_INCOMPLETE),
            State;
        error ->
            State
    end;
maybe_reset_incomplete_request(_StreamId, State) ->
    State.

test_discarded_uni_streams(#state{discarded_uni_streams = D}) ->
    D.

test_stream_buffers(#state{stream_buffers = Buffers}) ->
    Buffers.

test_stream_data_buffers(#state{stream_data_buffers = Buffers}) ->
    Buffers.

test_stream_handlers(#state{stream_handlers = Handlers}) ->
    Handlers.

test_deferred_requests(#state{deferred_requests = Q}) ->
    Q.

test_streams(#state{streams = Streams}) ->
    Streams.

test_unread_streams(#state{unread_streams = Unread}) ->
    Unread.

test_claimed_streams(#state{claimed_uni_streams = Uni, claimed_bidi_streams = Bidi}) ->
    maps:merge(Uni, Bidi).

test_bidi_type_buffers(#state{bidi_type_buffers = Buffers}) ->
    Buffers.

test_blocked_streams(#state{blocked_streams = Blocked}) ->
    Blocked.

test_pending_response_headers(#state{pending_response_headers = Pending}) ->
    Pending.

test_stream(StreamId, #state{streams = Streams}) ->
    maps:get(StreamId, Streams).

test_push_stream(PushId, #state{push_streams = Pushes}) ->
    maps:get(PushId, Pushes).

%% Check if a stream is a critical H3 stream
is_critical_stream(StreamId, #state{peer_control_stream = StreamId}) -> {true, control};
is_critical_stream(StreamId, #state{peer_encoder_stream = StreamId}) -> {true, qpack_encoder};
is_critical_stream(StreamId, #state{peer_decoder_stream = StreamId}) -> {true, qpack_decoder};
is_critical_stream(_, _) -> false.

%%====================================================================
%% Internal: Sending
%%====================================================================

send_request(
    Marked,
    Opts,
    #state{
        quic_conn = QuicConn,
        qpack_encoder = Encoder,
        next_stream_id = NextId
    } = State
) ->
    Headers = plain_fields(Marked),
    %% RFC 9114 §4.2.2: enforce peer's max field section size.
    case validate_outbound_headers(Headers, State) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            %% RFC 9114 §4.2 / §4.3.1: apply the same malformed-message and
            %% pseudo-header rules used on inbound, so we never emit a
            %% request that we would reject on receive.
            case validate_outbound_request_headers(Headers, State) of
                {error, Reason} ->
                    {error, Reason};
                ok ->
                    send_request_validated(
                        {Headers, Marked}, Opts, QuicConn, Encoder, NextId, State
                    )
            end
    end.

validate_outbound_request_headers(Headers, State) ->
    try
        validate_field_names_and_values(Headers),
        check_duplicate_headers(Headers),
        Template = #h3_stream{id = 0, type = request, state = open, headers = Headers},
        Stream = do_update_stream_with_headers(Headers, Template, false),
        validate_request_headers(Stream, State#state.peer_connect_enabled),
        ok
    catch
        throw:{header_error, Reason} -> {error, Reason}
    end.

send_request_validated({Headers, Marked}, Opts, QuicConn, Encoder, NextId, State0) ->
    %% end_stream defaults to true for requests without body (GET, HEAD, etc.)
    EndStream = maps:get(end_stream, Opts, true),
    Flow = maps:get(flow_control, Opts, auto),
    case quic:open_stream(QuicConn) of
        {ok, StreamId} ->
            State =
                case State0 of
                    #state{has_early_keys = true, quic_connected = false} ->
                        take_early_data_rejection(State0);
                    _ ->
                        State0
                end,
            %% Before HEADERS, so no response byte is credited by delivery.
            ok =
                case Flow of
                    manual ->
                        quic_connection:set_stream_flow_control(
                            QuicConn, StreamId, {manual, 0}
                        );
                    _ ->
                        ok
                end,
            %% Use encode/3 with StreamId for section ack tracking
            {Encoded, Encoder1} = quic_qpack:encode(
                mark_fields(Headers, Marked), StreamId, Encoder
            ),
            %% RFC 9204: Send encoder instructions BEFORE the HEADERS frame
            %% so peer has dynamic table entries before receiving references
            State1 = State#state{qpack_encoder = Encoder1},
            send_request_headers(
                send_encoder_instructions(State1),
                StreamId,
                Headers,
                Encoded,
                {EndStream, Flow},
                NextId
            );
        {error, Reason} ->
            {error, Reason}
    end.

%% Encoder instructions that went out commit the encoder: a failed
%% HEADERS write after them returns the state that holds it.
send_request_headers({error, _} = Error, _StreamId, _Headers, _Encoded, _Mode, _NextId) ->
    Error;
send_request_headers(
    {ok, #state{quic_conn = QuicConn, streams = Streams} = State2},
    StreamId,
    Headers,
    Encoded,
    {EndStream, Flow},
    NextId
) ->
    HeadersFrame = quic_h3_frame:encode_headers(Encoded),
    case quic:send_data(QuicConn, StreamId, HeadersFrame, EndStream) of
        ok ->
            StreamState =
                case EndStream of
                    true -> half_closed_local;
                    false -> open
                end,
            Method =
                case lists:keyfind(<<":method">>, 1, Headers) of
                    {<<":method">>, M} -> M;
                    false -> undefined
                end,
            Stream = #h3_stream{
                id = StreamId,
                type = request,
                %% Kept so the response can be read against the
                %% request: a HEAD response carries a
                %% Content-Length but no body.
                method = Method,
                state = StreamState,
                frame_state = expecting_headers,
                is_connect = (Method =:= <<"CONNECT">>),
                flow = Flow
            },
            State3 = State2#state{
                next_stream_id = NextId + 4,
                streams = Streams#{StreamId => Stream}
            },
            {ok, StreamId, State3};
        {error, Reason} ->
            {error, Reason, State2}
    end.

%% Coalesce a full response: send_response then a final send_data with end-stream
%% in one connection call. Reuses do_send_response/4 (validation, QPACK, HEADERS
%% buffering) and do_send_data/4 (which prepends the buffered HEADERS so they ride
%% in the same QUIC packet as the body). HEAD, 204 and 304 end on their HEADERS.
do_respond(_StreamId, Status, _Headers, _Body, _State) when
    is_integer(Status), Status >= 100, Status < 200, Status =/= 101
->
    %% RFC 9110 Section 15.2: a 1xx is interim; send it with send_response/4.
    {error, informational_status};
do_respond(StreamId, Status, Headers, Body, State) ->
    NoContent = ends_on_headers(StreamId, Status, State),
    case do_send_response(StreamId, Status, Headers, State) of
        {ok, State1} when NoContent ->
            {ok, State1};
        {ok, State1} ->
            case do_send_data(StreamId, Body, true, State1) of
                {ok, _} = Ok -> Ok;
                {error, Reason} -> {error, Reason, State1}
            end;
        Err ->
            Err
    end.

%% A no-content final response, except on a CONNECT tunnel.
ends_on_headers(StreamId, Status, #state{streams = Streams}) ->
    case Streams of
        #{StreamId := #h3_stream{is_connect = false, method = Method}} ->
            no_content_status(Method, Status);
        _ ->
            false
    end.

%% RFC 9110 Section 6.4.1: a final response to HEAD, or a 204 or 304, has no content.
no_content_status(Method, Status) when is_integer(Status), Status >= 200 ->
    (Method =:= <<"HEAD">>) orelse (Status =:= 204) orelse (Status =:= 304);
no_content_status(_Method, _Status) ->
    false.

do_send_response(
    _StreamId,
    Status,
    _Headers,
    _State
) when not is_integer(Status); Status < 100; Status > 599 ->
    %% RFC 9114 §4.3.2: :status must be a valid HTTP status code.
    {error, {invalid_status, Status}};
do_send_response(_StreamId, 101, _Headers, _State) ->
    %% RFC 9114 Section 4.5: HTTP/3 has no 101 (Switching Protocols).
    {error, status_101_forbidden};
do_send_response(
    StreamId,
    Status,
    Marked,
    #state{
        qpack_encoder = Encoder,
        streams = Streams
    } = State
) ->
    Headers = plain_fields(Marked),
    AllHeaders = with_status(
        Status, outbound_response_headers(Status, request_method(StreamId, Streams), Headers)
    ),
    %% RFC 9114 Section 4.2.2: Validate outbound headers against peer's limit
    case validate_outbound_headers(AllHeaders, State) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            case live_stream(StreamId, Streams) of
                {ok, #h3_stream{stopped = Code}} when Code =/= undefined ->
                    {error, stream_closed};
                {ok, Stream} ->
                    %% Use encode/3 with StreamId for section ack tracking
                    {Encoded, Encoder1} = quic_qpack:encode(
                        mark_fields(AllHeaders, Marked), StreamId, Encoder
                    ),
                    %% RFC 9204: Send encoder instructions BEFORE the HEADERS frame
                    State1 = State#state{qpack_encoder = Encoder1},
                    case send_encoder_instructions(State1) of
                        {ok, State2} ->
                            HeadersFrame = quic_h3_frame:encode_headers(Encoded),
                            Stream1 = Stream#h3_stream{status = Status, headers = AllHeaders},
                            finish_send_response(StreamId, Status, HeadersFrame, Stream1, State2);
                        {error, _} = Error ->
                            Error
                    end;
                error ->
                    {error, unknown_stream}
            end
    end.

%% Final response (>= 200) on a normal request: buffer the HEADERS so they
%% coalesce into the same QUIC packet as the first body chunk (flushed by
%% do_send_data/4 or do_send_trailers/3). The QPACK encoder instructions were
%% already sent, preserving RFC 9204 ordering.
%%
%% A CONNECT response and informational (1xx) responses are sent immediately,
%% never buffered: a CONNECT tunnel's 200 must reach the client before any
%% tunnel DATA (and the server may send none until the client does), so
%% buffering it would deadlock the tunnel.
finish_send_response(StreamId, Status, HeadersFrame, Stream1, State) when
    Status >= 200, not Stream1#h3_stream.is_connect
->
    case no_content_status(Stream1#h3_stream.method, Status) of
        true ->
            end_on_headers(StreamId, HeadersFrame, Stream1, State);
        false ->
            Pending = maps:put(StreamId, HeadersFrame, State#state.pending_response_headers),
            {ok, State#state{
                streams = (State#state.streams)#{StreamId => Stream1},
                pending_response_headers = Pending
            }}
    end;
finish_send_response(StreamId, _Status, HeadersFrame, Stream1, State) ->
    send_response_headers_now(StreamId, HeadersFrame, Stream1, State).

%% A HEAD, 204 or 304 response is complete on its HEADERS, sent with the FIN.
end_on_headers(StreamId, HeadersFrame, Stream1, State) ->
    case quic:send_data(State#state.quic_conn, StreamId, HeadersFrame, true) of
        ok ->
            Pending = maps:remove(StreamId, State#state.pending_response_headers),
            State1 = remember_no_content(StreamId, State#state{pending_response_headers = Pending}),
            {ok, store_stream(StreamId, close_half(local, Stream1), State1)};
        {error, Reason} ->
            {error, Reason, State}
    end.

send_response_headers_now(StreamId, HeadersFrame, Stream1, State) ->
    case quic:send_data(State#state.quic_conn, StreamId, HeadersFrame, false) of
        ok ->
            {ok, State#state{streams = (State#state.streams)#{StreamId => Stream1}}};
        {error, Reason} ->
            {error, Reason, State}
    end.

do_send_data(StreamId, Data, Fin, State) ->
    case response_gate(StreamId, State) of
        ended -> {ok, State};
        no_final_response -> {error, no_final_response};
        stopped -> {error, stream_closed};
        open -> send_data_frame(StreamId, Data, Fin, State)
    end.

send_data_frame(
    StreamId,
    Data,
    Fin,
    #state{quic_conn = QuicConn, streams = Streams, pending_response_headers = Pending} = State
) ->
    case live_stream(StreamId, Streams) of
        {ok, Stream} ->
            DataFrame = quic_h3_frame:encode_data(Data),
            %% Prepend any buffered response HEADERS so HEADERS + first body
            %% chunk ride in one QUIC packet.
            {Payload, Pending1} =
                case maps:take(StreamId, Pending) of
                    {HeadersFrame, P1} -> {<<HeadersFrame/binary, DataFrame/binary>>, P1};
                    error -> {DataFrame, Pending}
                end,
            case quic:send_data(QuicConn, StreamId, Payload, Fin) of
                ok ->
                    Stream1 =
                        case Fin of
                            true -> close_half(local, Stream);
                            false -> Stream
                        end,
                    {ok,
                        store_stream(StreamId, Stream1, State#state{
                            pending_response_headers = Pending1
                        })};
                {error, Reason} ->
                    {error, Reason}
            end;
        error ->
            {error, unknown_stream}
    end.

do_send_trailers(StreamId, Trailers, State) ->
    case response_gate(StreamId, State) of
        ended -> {ok, State};
        no_final_response -> {error, no_final_response};
        stopped -> {error, stream_closed};
        open -> encode_and_send_trailers(StreamId, Trailers, State)
    end.

encode_and_send_trailers(
    StreamId,
    Marked,
    #state{
        qpack_encoder = Encoder,
        streams = Streams
    } = State
) ->
    Trailers = plain_fields(Marked),
    %% RFC 9114 Section 4.2.2: Validate outbound headers against peer's limit
    case validate_outbound_headers(Trailers, State) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            case live_stream(StreamId, Streams) of
                {ok, #h3_stream{is_connect = true}} ->
                    %% RFC 9114 §4.4: no trailers on CONNECT tunnel streams
                    {error, connect_tunnel};
                {ok, Stream} ->
                    %% Use encode/3 with StreamId for section ack tracking
                    {Encoded, Encoder1} = quic_qpack:encode(
                        mark_fields(Trailers, Marked), StreamId, Encoder
                    ),
                    %% RFC 9204: Send encoder instructions BEFORE the HEADERS frame
                    State1 = State#state{qpack_encoder = Encoder1},
                    send_trailers_frame(
                        send_encoder_instructions(State1), StreamId, Trailers, Encoded, Stream
                    );
                error ->
                    {error, unknown_stream}
            end
    end.

%% RFC 9110 Section 6.4.1: nothing follows a HEAD, 204 or 304 response, even after the stream.
response_gate(StreamId, #state{role = server, streams = Streams} = State) ->
    case Streams of
        #{StreamId := #h3_stream{reset = true}} ->
            open;
        #{StreamId := #h3_stream{stopped = Code} = Stream} when Code =/= undefined ->
            case stream_gate(Stream) of
                ended -> ended;
                _ -> stopped
            end;
        #{StreamId := Stream} ->
            stream_gate(Stream);
        #{} ->
            ended_or_open(no_content_ended(StreamId, State))
    end;
response_gate(_StreamId, _State) ->
    open.

%% RFC 9114 Section 4.1: no DATA or trailers ahead of the final response.
stream_gate(#h3_stream{status = Status}) when not is_integer(Status); Status < 200 ->
    no_final_response;
stream_gate(#h3_stream{is_connect = true}) ->
    open;
stream_gate(#h3_stream{method = Method, status = Status}) ->
    ended_or_open(no_content_status(Method, Status)).

ended_or_open(true) -> ended;
ended_or_open(false) -> open.

no_content_ended(Key, #state{no_content_ended = {Ended, _}}) ->
    sets:is_element(Key, Ended).

remember_no_content(Key, #state{no_content_ended = {Ended, Order}} = State) ->
    case sets:is_element(Key, Ended) of
        true ->
            State;
        false ->
            Ended1 = sets:add_element(Key, Ended),
            State#state{no_content_ended = forget_oldest(Ended1, queue:in(Key, Order))}
    end.

forget_oldest(Ended, Order) ->
    case sets:size(Ended) > ?NO_CONTENT_ENDED_MAX of
        true ->
            {{value, Oldest}, Order1} = queue:out(Order),
            {sets:del_element(Oldest, Ended), Order1};
        false ->
            {Ended, Order}
    end.

forget_no_content(Key, #state{no_content_ended = {Ended, Order}} = State) ->
    case sets:is_element(Key, Ended) of
        true ->
            Order1 = queue:delete(Key, Order),
            State#state{no_content_ended = {sets:del_element(Key, Ended), Order1}};
        false ->
            State
    end.

send_trailers_frame({error, _} = Error, _StreamId, _Trailers, _Encoded, _Stream) ->
    Error;
send_trailers_frame(
    {ok, #state{quic_conn = QuicConn} = State2},
    StreamId,
    Trailers,
    Encoded,
    Stream
) ->
    TrailersFrame = quic_h3_frame:encode_headers(Encoded),
    %% Flush any still-buffered response HEADERS ahead of the
    %% trailers (a response with HEADERS + trailers but no body).
    {Payload, Pending1} =
        case maps:take(StreamId, State2#state.pending_response_headers) of
            {HeadersFrame, P1} ->
                {<<HeadersFrame/binary, TrailersFrame/binary>>, P1};
            error ->
                {TrailersFrame, State2#state.pending_response_headers}
        end,
    case quic:send_data(QuicConn, StreamId, Payload, true) of
        ok ->
            Stream1 = close_half(local, Stream#h3_stream{trailers = Trailers}),
            State3 = State2#state{pending_response_headers = Pending1},
            {ok, store_stream(StreamId, Stream1, State3)};
        {error, Reason} ->
            {error, Reason, State2}
    end.

do_cancel_stream(
    StreamId,
    ErrorCode,
    #state{streams = Streams, pending_response_headers = Pending} = State
) ->
    State1 = reset_request_stream(StreamId, ErrorCode, forget_no_content(StreamId, State)),
    %% Drop what the cancelled stream was holding: unsent HEADERS, the
    %% partial frame buffer, and any body no handler claimed.
    State2 = release_buffered(StreamId, State1),
    State2#state{
        streams = abort_reading(StreamId, ErrorCode, Streams, State2),
        pending_response_headers = maps:remove(StreamId, Pending),
        stream_buffers = maps:remove(StreamId, State2#state.stream_buffers)
    }.

%% A stream this side reset is known only so that its bytes are dropped.
live_stream(StreamId, Streams) ->
    case Streams of
        #{StreamId := #h3_stream{reset = true}} -> error;
        #{StreamId := Stream} -> {ok, Stream};
        _ -> error
    end.

%% RFC 9114 Section 4.1.1: a cancelled request stops being read as well.
%% Until the peer's FIN or reset has been seen here the entry stays,
%% closed, so that what arrives is dropped instead of being read as a new
%% request. That holds when QUIC no longer knows the stream too: it has
%% the stream's end, which is still on its way to this process.
abort_reading(StreamId, ErrorCode, Streams, State) ->
    case Streams of
        #{StreamId := Stream} ->
            case stop_reading(StreamId, ErrorCode, Stream, State) of
                true ->
                    Streams#{
                        StreamId := Stream#h3_stream{
                            state = closed, reset = true, data_remaining = 0
                        }
                    };
                false ->
                    maps:remove(StreamId, Streams)
            end;
        _ ->
            Streams
    end.

%% Sends STOP_SENDING unless the peer's end of the stream has been seen;
%% true when it has not.
stop_reading(StreamId, ErrorCode, #h3_stream{state = StreamState}, #state{quic_conn = QuicConn}) when
    StreamState =:= open; StreamState =:= half_closed_local
->
    _ = quic:stop_sending(QuicConn, StreamId, ErrorCode),
    true;
stop_reading(_StreamId, _ErrorCode, _Stream, _State) ->
    false.

%%====================================================================
%% Internal: Per-stream Handler Registration
%%====================================================================

%% Reply to a write on StreamId. A send_queue_full refusal is remembered
%% so the stream is told `send_ready' once the queue drains.
write_reply(From, StreamId, {ok, State1}, _State) ->
    {keep_state, watch_answered(StreamId, From, State1), [{reply, From, ok}]};
write_reply(From, StreamId, {error, Reason}, State) ->
    {keep_state, note_refusal(StreamId, Reason, From, State), [{reply, From, {error, Reason}}]};
write_reply(From, StreamId, {error, Reason, State1}, _State) ->
    {keep_state, note_refusal(StreamId, Reason, From, State1), [{reply, From, {error, Reason}}]}.

note_refusal(StreamId, send_queue_full, {Caller, _Tag}, #state{send_blocked = Blocked} = State) ->
    %% One request covers every stream refused until QUIC answers it.
    map_size(Blocked) =:= 0 andalso quic_connection:notify_send_ready(State#state.quic_conn),
    State#state{send_blocked = Blocked#{StreamId => Caller}};
note_refusal(_StreamId, _Reason, _From, State) ->
    State.

%% The QUIC send queue has drained: whoever was refused on each stream may
%% write again.
tell_send_ready(#state{send_blocked = Blocked} = State) ->
    Conn = self(),
    maps:foreach(
        fun(StreamId, Caller) -> Caller ! {quic_h3, Conn, {send_ready, StreamId}} end, Blocked
    ),
    State#state{send_blocked = #{}}.

stream_call(From, {set_stream_handler, StreamId, HandlerPid, Opts}, State) ->
    case do_set_stream_handler(StreamId, HandlerPid, Opts, State) of
        {ok, State1} ->
            {keep_state, State1, [{reply, From, ok}]};
        {ok, BufferedChunks, State1} ->
            {keep_state, State1, [{reply, From, {ok, BufferedChunks}}]};
        {error, Reason} ->
            {keep_state_and_data, [{reply, From, {error, Reason}}]}
    end;
stream_call(From, {unset_stream_handler, StreamId}, State) ->
    State1 = do_unset_stream_handler(StreamId, State),
    {keep_state, State1, [{reply, From, ok}]};
stream_call({Caller, _Tag} = From, {consume, StreamId, Bytes}, State) ->
    {Reply, State1} = do_consume(StreamId, Bytes, Caller, State),
    {keep_state, State1, [{reply, From, Reply}]}.

%% Credit for Bytes of payload the reader has processed. Framing around it
%% is credited as it is parsed, so the reader counts payload only.
do_consume(StreamId, Bytes, Caller, #state{streams = Streams} = State) ->
    case Streams of
        #{StreamId := #h3_stream{reset = true}} ->
            {{error, unknown_stream}, State};
        #{StreamId := #h3_stream{flow = manual} = Stream} ->
            Settled = settle(is_handler(Caller, StreamId, State), Bytes, Stream),
            Stream1 = report_consumed(StreamId, Settled, State),
            {ok, State#state{streams = Streams#{StreamId => Stream1}}};
        #{StreamId := #h3_stream{owner_unconsumed = OwnerOwed} = Stream} when OwnerOwed > 0 ->
            %% A handler has the stream on `auto': what the owner consumes
            %% earns nothing now, and is no longer owed after it.
            Stream1 =
                case is_handler(Caller, StreamId, State) of
                    true -> Stream;
                    false -> Stream#h3_stream{owner_unconsumed = max(0, OwnerOwed - Bytes)}
                end,
            {ok, State#state{streams = Streams#{StreamId => Stream1}}};
        #{StreamId := #h3_stream{}} ->
            {ok, State};
        _ ->
            consume_claimed(StreamId, Bytes, State)
    end.

%% Bytes are taken from what the caller was given first, then from the
%% rest: the owner may have passed on some of its own, or the handler left
%% the counting to another process.
settle(ByHandler, Bytes, #h3_stream{unconsumed = Owed, owner_unconsumed = OwnerOwed} = Stream) ->
    Left = max(0, Owed - Bytes),
    OwnerLeft =
        case ByHandler of
            true -> min(OwnerOwed, Left);
            false -> max(0, OwnerOwed - Bytes)
        end,
    Stream#h3_stream{unconsumed = Left, owner_unconsumed = OwnerLeft}.

is_handler(Pid, StreamId, #state{stream_handlers = Handlers}) ->
    case Handlers of
        #{StreamId := {Pid, _MonRef}} -> true;
        #{} -> false
    end.

%% A claimed stream's credit is kept by QUIC: a no-op on an `auto' claim.
consume_claimed(StreamId, Bytes, #state{quic_conn = QuicConn} = State) ->
    case claimed_stream_direction(StreamId, State) of
        {ok, _Direction} -> {quic_connection:consume(QuicConn, StreamId, Bytes), State};
        error -> {{error, unknown_stream}, State}
    end.

%% The stream offset the reader has accounted for: everything received,
%% less payload it has not consumed yet. The unparsed tail is a frame
%% still arriving, framing like the rest, except behind a field section
%% waiting on the encoder stream, where it can hold body.
consumed_offset(StreamId, #h3_stream{received = Received, unconsumed = Owed}, State) ->
    Received - blocked_tail(StreamId, State) - Owed.

blocked_tail(StreamId, #state{blocked_streams = Blocked, stream_buffers = Buffers}) ->
    case is_map_key(StreamId, Blocked) of
        true -> quic_h3_buffer:size(maps:get(StreamId, Buffers, <<>>));
        false -> 0
    end.

report_consumed(StreamId, #h3_stream{consumed_sent = Sent} = Stream, State) ->
    case consumed_offset(StreamId, Stream, State) of
        Offset when Offset > Sent ->
            quic_connection:stream_consumed(State#state.quic_conn, StreamId, Offset),
            Stream#h3_stream{consumed_sent = Offset};
        _ ->
            Stream
    end.

%% After a parse pass: when everything delivered has been consumed, the
%% framing just parsed is credited here, since no consume/3 will follow it.
%% The first pass over a stream the owner reads also turns it manual. QUIC
%% needs no telling when the request ended with nothing to consume.
report_overhead(StreamId, #h3_stream{flow = held} = Stream, #state{owner_reads = true} = State) ->
    #h3_stream{state = StreamState, unconsumed = Owed} = Stream,
    Ended = StreamState =:= half_closed_remote orelse StreamState =:= closed,
    case Ended andalso Owed =:= 0 of
        true -> Stream#h3_stream{flow = manual};
        false -> make_manual(StreamId, Stream, 0, State)
    end;
report_overhead(StreamId, #h3_stream{flow = Flow, unconsumed = 0} = Stream, State) when
    Flow =/= auto
->
    report_consumed(StreamId, Stream, State);
report_overhead(_StreamId, Stream, _State) ->
    Stream.

%% Payload handed to a manual or held stream is owed until consumed, by the
%% owner when that is who it was handed to.
owe(_StreamId, #h3_stream{flow = auto} = Stream, _Payload, _State) ->
    Stream;
owe(StreamId, Stream, Payload, #state{owner_reads = OwnerReads, owner = Owner} = State) ->
    #h3_stream{unconsumed = Owed, owner_unconsumed = OwnerOwed} = Stream,
    Size = byte_size(Payload),
    Stream1 = Stream#h3_stream{unconsumed = Owed + Size},
    case OwnerReads andalso body_reader(StreamId, State) =:= {ok, Owner} of
        true -> Stream1#h3_stream{owner_unconsumed = OwnerOwed + Size};
        false -> Stream1
    end.

%% Switch a stream to manual credit. Payload its handler is about to be
%% given (Pending) counts as not yet consumed, and so does what the owner
%% still owes.
make_manual(StreamId, #h3_stream{owner_unconsumed = OwnerOwed} = Stream, Pending, State) ->
    Stream1 = Stream#h3_stream{flow = manual, unconsumed = OwnerOwed + Pending},
    Offset = consumed_offset(StreamId, Stream1, State),
    quic_connection:set_stream_flow_control(State#state.quic_conn, StreamId, {manual, Offset}),
    Stream1#h3_stream{consumed_sent = Offset}.

make_auto(StreamId, #h3_stream{flow = Flow} = Stream, State) when Flow =/= auto ->
    quic_connection:set_stream_flow_control(State#state.quic_conn, StreamId, auto),
    Stream#h3_stream{flow = auto, unconsumed = 0};
make_auto(_StreamId, Stream, _State) ->
    Stream.

%% Register a handler process to receive stream data
do_set_stream_handler(StreamId, HandlerPid, Opts, #state{streams = Streams} = State) ->
    case live_stream(StreamId, Streams) of
        {ok, _Stream} ->
            register_stream_handler(StreamId, HandlerPid, Opts, State);
        error ->
            {error, unknown_stream}
    end.

register_stream_handler(
    StreamId,
    HandlerPid,
    Opts,
    #state{
        stream_handlers = Handlers,
        stream_data_buffers = Buffers
    } = State
) ->
    MonRef = erlang:monitor(process, HandlerPid),
    NewHandlers = Handlers#{StreamId => {HandlerPid, MonRef}},
    Chunks =
        case maps:find(StreamId, Buffers) of
            {ok, {Buffered, _Size, _HadFin}} -> Buffered;
            error -> []
        end,
    State1 = set_flow(StreamId, Opts, iolist_size([D || {D, _} <- Chunks]), State),
    case Chunks of
        [] ->
            {ok, State1#state{stream_handlers = NewHandlers}};
        _ ->
            State2 = release_buffered(StreamId, State1#state{stream_handlers = NewHandlers}),
            drain_buffered_data(StreamId, HandlerPid, Chunks, Opts, State2)
    end.

%% Apply `flow_control'; without it a held stream goes auto, others keep their mode.
set_flow(StreamId, Opts, Pending, #state{streams = Streams} = State) ->
    #{StreamId := #h3_stream{flow = Flow} = Stream} = Streams,
    Stream1 =
        case {maps:get(flow_control, Opts, chosen_flow(Flow)), Flow} of
            {manual, manual} ->
                Stream;
            {manual, _} ->
                make_manual(StreamId, Stream, Pending, State);
            {auto, _} ->
                make_auto(StreamId, Stream, State);
            {_, Unread} when Unread =:= held; Unread =:= abandoned ->
                make_auto(StreamId, Stream, State);
            _ ->
                Stream
        end,
    State#state{streams = Streams#{StreamId => Stream1}}.

chosen_flow(held) -> auto;
chosen_flow(abandoned) -> auto;
chosen_flow(Flow) -> Flow.

drain_buffered_data(StreamId, HandlerPid, Chunks, Opts, State) ->
    OrderedChunks = lists:reverse(Chunks),
    case maps:get(drain_buffer, Opts, true) of
        true ->
            {ok, OrderedChunks, State};
        false ->
            Conn = self(),
            [
                HandlerPid ! {quic_h3, Conn, {data, StreamId, Data, Fin}}
             || {Data, Fin} <- OrderedChunks
            ],
            {ok, State}
    end.

%% A stream handler went down: its stream stops waiting on it.
handler_down(Ref, #state{stream_handlers = Handlers} = State) ->
    case find_handler_by_ref(Ref, Handlers) of
        {ok, StreamId} ->
            {keep_state, do_unset_stream_handler(StreamId, State)};
        error ->
            answerer_down(Ref, State)
    end.

%% An answered held stream stays readable while its answerer may still register.
watch_answered(StreamId, {Pid, _Tag}, #state{role = server} = State) ->
    case answered_unread(StreamId, State) of
        true ->
            Ref = erlang:monitor(process, Pid),
            Live = prune_answered(State),
            State#state{answered_unread = Live#{Ref => StreamId}};
        false ->
            State
    end;
watch_answered(_StreamId, _From, State) ->
    State.

answered_unread(StreamId, #state{streams = Streams}) ->
    case Streams of
        #{StreamId := #h3_stream{flow = held, state = half_closed_local, reset = false}} -> true;
        _ -> false
    end.

%% Entries for streams that registered, ended or were reset meanwhile.
prune_answered(#state{answered_unread = Answered} = State) ->
    maps:filter(
        fun(Ref, StreamId) ->
            case answered_unread(StreamId, State) of
                true ->
                    true;
                false ->
                    erlang:demonitor(Ref, [flush]),
                    false
            end
        end,
        Answered
    ).

answerer_down(Ref, #state{answered_unread = Answered} = State) ->
    case maps:take(Ref, Answered) of
        {StreamId, Rest} ->
            {keep_state, settle_unread(StreamId, State#state{answered_unread = Rest})};
        error ->
            keep_state_and_data
    end.

%% Nobody will read the body: stopped now if it has started, else once it
%% does, so a stream that only carries datagrams is left alone.
settle_unread(StreamId, #state{streams = Streams} = State) ->
    case answered_unread(StreamId, State) of
        true ->
            #{StreamId := Stream} = Streams,
            {Stream1, State1} =
                case body_started(Stream) of
                    true -> abandon_reading(StreamId, held_fin(StreamId, State), Stream, State);
                    false -> {Stream#h3_stream{flow = abandoned}, State}
                end,
            store_stream(StreamId, Stream1, State1);
        false ->
            State
    end.

%% The client is asked to stop sending, and what it sent is dropped: with
%% H3_NO_ERROR once the response is complete (RFC 9114 Section 4.1), with
%% H3_REQUEST_CANCELLED when the client stopped it (Section 4.1.1).
%% After the client's FIN there is nothing to stop and the stream is over.
%% Trailers still to be read, blocked or not, are cancelled for QPACK (RFC
%% 9204 Section 2.2.2.2).
abandon_reading(StreamId, Fin, Stream, State) ->
    State1 = cancel_sections(StreamId, release_buffered(StreamId, State)),
    Reset = not Fin andalso stop_reading(StreamId, abandon_code(Stream), Stream, State1),
    Closed = Stream#h3_stream{state = closed, reset = Reset, data_remaining = 0},
    {Closed, State1#state{stream_buffers = maps:remove(StreamId, State1#state.stream_buffers)}}.

%% Whether the FIN has come, for a stream that waits for the encoder stream.
held_fin(StreamId, #state{blocked_streams = Blocked}) ->
    case Blocked of
        #{StreamId := {_RIC, _Section, Fin}} -> Fin;
        #{} -> false
    end.

abandon_code(#h3_stream{stopped = undefined}) -> ?H3_NO_ERROR;
abandon_code(_Stream) -> ?H3_REQUEST_CANCELLED.

body_started(#h3_stream{body_received = Received, data_remaining = Remaining}) ->
    (Received > 0) orelse (Remaining > 0).

%% Unregister a stream handler
do_unset_stream_handler(StreamId, #state{stream_handlers = Handlers} = State) ->
    case maps:take(StreamId, Handlers) of
        {{_Pid, MonRef}, NewHandlers} ->
            erlang:demonitor(MonRef, [flush]),
            release_stream(StreamId, State#state{stream_handlers = NewHandlers});
        error ->
            State
    end.

%% The owner takes the stream back when it reads the bodies. What the
%% handler was given counts as consumed, whether it left or ended: nobody
%% else has it. What the owner was given before is still owed. Otherwise
%% nobody is left to consume, and credit follows delivery again.
release_stream(StreamId, #state{streams = Streams, owner_reads = true} = State) ->
    case live_stream(StreamId, Streams) of
        {ok, #h3_stream{flow = manual, owner_unconsumed = OwnerOwed} = Stream} ->
            Stream1 = report_consumed(
                StreamId, Stream#h3_stream{unconsumed = OwnerOwed}, State
            ),
            State#state{streams = Streams#{StreamId => Stream1}};
        {ok, Stream} ->
            State#state{streams = Streams#{StreamId => make_manual(StreamId, Stream, 0, State)}};
        error ->
            State
    end;
release_stream(StreamId, #state{streams = Streams} = State) ->
    case Streams of
        #{StreamId := #h3_stream{flow = manual} = Stream} ->
            State#state{streams = Streams#{StreamId => make_auto(StreamId, Stream, State)}};
        _ ->
            State
    end.

%% Find stream ID by monitor reference
find_handler_by_ref(Ref, Handlers) ->
    find_handler_by_ref_iter(Ref, maps:iterator(Handlers)).

find_handler_by_ref_iter(Ref, Iter) ->
    case maps:next(Iter) of
        {StreamId, {_Pid, Ref}, _} ->
            {ok, StreamId};
        {_StreamId, {_Pid, _OtherRef}, NextIter} ->
            find_handler_by_ref_iter(Ref, NextIter);
        none ->
            error
    end.

%% Hand a piece of body to whoever is reading it, or refuse it.
%%
%% A server holds a body only until the application registers a handler, so
%% what is bounded is what the connection holds across all of its streams,
%% not what a stream carries: with a handler registered a body of any size
%% streams through. A piece that would take the connection past its budget
%% resets that stream with H3_EXCESSIVE_LOAD; the connection carries on.
deliver_body(StreamId, Payload, false, #h3_stream{flow = abandoned}, _State) when
    Payload =/= <<>>
->
    {error, {stop_reading, StreamId}};
deliver_body(StreamId, Payload, Fin, Stream, State) ->
    case body_fits(StreamId, Payload, State) of
        true ->
            State1 = notify_stream_data(StreamId, Payload, Fin, State),
            {ok, finish_on_fin(owe(StreamId, Stream, Payload, State), Fin), State1};
        false ->
            {error, {stream_reset, StreamId, ?H3_EXCESSIVE_LOAD}}
    end.

finish_on_fin(Stream, true) ->
    close_half(remote, Stream#h3_stream{frame_state = complete});
finish_on_fin(Stream, false) ->
    Stream.

%% A FIN closes one direction. A stream whose other direction was already
%% closed is finished, and `closed' is what store_stream/3 drops on. The
%% field used to be assigned rather than combined, so whichever FIN came
%% last decided the state and no stream ever reached `closed'.
close_half(_Side, #h3_stream{state = closed} = Stream) ->
    Stream;
close_half(remote, #h3_stream{state = half_closed_local} = Stream) ->
    Stream#h3_stream{state = closed};
close_half(remote, Stream) ->
    Stream#h3_stream{state = half_closed_remote};
close_half(local, #h3_stream{state = half_closed_remote} = Stream) ->
    Stream#h3_stream{state = closed};
close_half(local, Stream) ->
    Stream#h3_stream{state = half_closed_local}.

%% A finished stream is not kept: its entry holds the header list for the
%% life of the connection, and an unfinished-looking map also stops a
%% GOAWAY-ed connection from ever draining. A body no handler came for
%% goes with it, since none can register for the stream any more.
store_stream(StreamId, #h3_stream{state = closed, reset = false}, State) ->
    State1 = forget_watchers(StreamId, release_buffered(StreamId, State)),
    State1#state{streams = maps:remove(StreamId, State1#state.streams)};
store_stream(StreamId, Stream, #state{streams = Streams} = State) ->
    State#state{streams = Streams#{StreamId => Stream}}.

%% A finished stream needs no handler and no answerer watch any more.
forget_watchers(StreamId, #state{stream_handlers = Handlers, answered_unread = Answered} = State) ->
    Handlers1 =
        case maps:take(StreamId, Handlers) of
            {{_Pid, MonRef}, Rest} ->
                erlang:demonitor(MonRef, [flush]),
                Rest;
            error ->
                Handlers
        end,
    Answered1 = maps:filter(
        fun
            (Ref, StreamId1) when StreamId1 =:= StreamId ->
                erlang:demonitor(Ref, [flush]),
                false;
            (_Ref, _StreamId1) ->
                true
        end,
        Answered
    ),
    State#state{stream_handlers = Handlers1, answered_unread = Answered1}.

%% Only what gets buffered is charged, not what a reader is handed.
body_fits(StreamId, Payload, State) ->
    case body_reader(StreamId, State) of
        {ok, _Reader} ->
            true;
        none ->
            Held = State#state.buffered_bytes + buffered_elsewhere(StreamId, State),
            Held + charge(Payload) =< State#state.max_buffered_body
    end.

%% Who is given a stream's body: its registered handler, else the owner on
%% a client or with `handler => none' on a server.
body_reader(StreamId, #state{stream_handlers = Handlers, owner = Owner} = State) ->
    case Handlers of
        #{StreamId := {HandlerPid, _MonRef}} -> {ok, HandlerPid};
        #{} when ?OWNER_READS(State) -> {ok, Owner};
        #{} -> none
    end.

%% What one retained chunk costs the budget.
charge(Payload) ->
    byte_size(Payload) + ?H3_BUFFER_CHUNK_OVERHEAD.

%% Send body data to its reader, or keep it until a handler registers. An
%% empty piece carries nothing unless it is the last: no credit holds back
%% a peer that sends only empty DATA frames, so it is dropped.
notify_stream_data(_StreamId, <<>>, false, State) ->
    State;
notify_stream_data(StreamId, Data, Fin, State) ->
    case body_reader(StreamId, State) of
        {ok, Reader} ->
            Reader ! {quic_h3, self(), {data, StreamId, Data, Fin}},
            State;
        none ->
            buffer_stream_data(StreamId, Data, Fin, State)
    end.

%% Buffer data for a stream (before handler registers).
buffer_stream_data(
    StreamId,
    Data,
    Fin,
    #state{stream_data_buffers = Buffers, buffered_bytes = Held} = State
) ->
    {Chunks, Size, HadFin} = maps:get(StreamId, Buffers, {[], 0, false}),
    Charge = charge(Data),
    NewBuffers = Buffers#{StreamId => {[{Data, Fin} | Chunks], Size + Charge, HadFin orelse Fin}},
    State#state{stream_data_buffers = NewBuffers, buffered_bytes = Held + Charge}.

%% Release what a stream was holding, when it is torn down or handed over.
release_buffered(StreamId, #state{stream_data_buffers = Buffers, buffered_bytes = Held} = State) ->
    case maps:take(StreamId, Buffers) of
        {{_Chunks, Size, _HadFin}, NewBuffers} ->
            State#state{stream_data_buffers = NewBuffers, buffered_bytes = max(0, Held - Size)};
        error ->
            State
    end.

%%====================================================================
%% Internal: Server Push (RFC 9114 Section 4.6)
%%====================================================================

%% Initiate a server push
%% 1. Allocate push ID (skipping cancelled IDs)
%% 2. Send PUSH_PROMISE on request stream
%% 3. Open push stream (unidirectional)
%% 4. Return push ID for subsequent data sending
do_push(RequestStreamId, Marked, #state{streams = Streams} = State) ->
    Headers = plain_fields(Marked),
    %% RFC 9114 §4.6: server MUST NOT push for a non-cacheable method.
    case cacheable_promised_method(Headers) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            case allocate_push_id(State) of
                {ok, PushId, State1} ->
                    case live_stream(RequestStreamId, Streams) of
                        error ->
                            {error, unknown_request_stream};
                        {ok, _} ->
                            do_push_internal(RequestStreamId, {Headers, Marked}, PushId, State1)
                    end;
                {error, Reason} ->
                    {error, Reason}
            end
    end.

%% RFC 9114 §4.6: only safe & cacheable methods (GET, HEAD) may be pushed.
cacheable_promised_method(Headers) ->
    case lists:keyfind(<<":method">>, 1, Headers) of
        {_, <<"GET">>} -> ok;
        {_, <<"HEAD">>} -> ok;
        {_, Method} -> {error, {non_cacheable_method, Method}};
        false -> {error, missing_method}
    end.

%% Allocate the next push ID
%% Returns {ok, PushId, State} | {error, Reason}
allocate_push_id(#state{max_push_id = undefined}) ->
    {error, push_not_enabled};
allocate_push_id(#state{next_push_id = Next, max_push_id = Max}) when Next > Max ->
    {error, max_push_id_exceeded};
allocate_push_id(#state{next_push_id = Next} = State) ->
    {ok, Next, State#state{next_push_id = Next + 1}}.

do_push_internal(
    RequestStreamId,
    {Headers, Marked},
    PushId,
    #state{
        quic_conn = QuicConn,
        qpack_encoder = Encoder,
        push_streams = PushStreams
    } = State
) ->
    %% RFC 9114 Section 4.2.2: Validate outbound headers against peer's limit
    case validate_outbound_headers(Headers, State) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            %% Encode headers for PUSH_PROMISE
            {Encoded, Encoder1} = quic_qpack:encode(
                mark_fields(Headers, Marked), RequestStreamId, Encoder
            ),
            State1 = State#state{qpack_encoder = Encoder1},
            case send_encoder_instructions(State1) of
                {ok, State2} ->
                    %% Send PUSH_PROMISE on request stream
                    PushPromiseFrame = quic_h3_frame:encode_push_promise(PushId, Encoded),
                    {<<":method">>, Method} = lists:keyfind(<<":method">>, 1, Headers),
                    do_push_send(
                        QuicConn,
                        RequestStreamId,
                        PushPromiseFrame,
                        {PushId, Method},
                        PushStreams,
                        State2
                    );
                {error, _} = Error ->
                    Error
            end
    end.

do_push_send(QuicConn, RequestStreamId, PushPromiseFrame, {PushId, Method}, PushStreams, State) ->
    case quic:send_data(QuicConn, RequestStreamId, PushPromiseFrame, false) of
        ok ->
            %% Open push stream (unidirectional, server-initiated)
            case quic:open_unidirectional_stream(QuicConn) of
                {ok, PushStreamId} ->
                    %% Send push stream header: Type(0x01) + Push ID
                    PushStreamType = quic_h3_frame:encode_stream_type(push),
                    PushIdVarint = quic_varint:encode(PushId),
                    PushStreamHeader = <<PushStreamType/binary, PushIdVarint/binary>>,
                    case quic:send_data(QuicConn, PushStreamId, PushStreamHeader, false) of
                        ok ->
                            %% Track push stream
                            Stream = #h3_stream{
                                id = PushStreamId,
                                type = push,
                                state = open,
                                method = Method,
                                frame_state = expecting_headers
                            },
                            %% next_push_id already incremented by allocate_push_id
                            State3 = State#state{
                                push_streams = maps:put(PushId, {PushStreamId, Stream}, PushStreams)
                            },
                            {ok, PushId, State3};
                        {error, Reason} ->
                            {error, Reason, State}
                    end;
                {error, Reason} ->
                    {error, Reason, State}
            end;
        {error, Reason} ->
            {error, Reason, State}
    end.

%% Send response headers on a push stream
do_send_push_response(_PushId, 101, _Headers, _State) ->
    %% RFC 9114 Section 4.5: HTTP/3 has no 101 (Switching Protocols).
    {error, status_101_forbidden};
do_send_push_response(
    PushId,
    Status,
    Marked,
    #state{
        push_streams = PushStreams,
        quic_conn = QuicConn,
        qpack_encoder = Encoder
    } = State
) ->
    Headers = plain_fields(Marked),
    %% A push answers a promised request, which is never a CONNECT.
    AllHeaders = with_status(Status, outbound_response_headers(Status, undefined, Headers)),
    %% RFC 9114 Section 4.2.2: Validate outbound headers against peer's limit
    case validate_outbound_headers(AllHeaders, State) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            case maps:find(PushId, PushStreams) of
                {ok, {StreamId, Stream}} ->
                    {Encoded, Encoder1} = quic_qpack:encode(
                        mark_fields(AllHeaders, Marked), StreamId, Encoder
                    ),
                    State1 = State#state{qpack_encoder = Encoder1},
                    case send_encoder_instructions(State1) of
                        {ok, State2} ->
                            HeadersFrame = quic_h3_frame:encode_headers(Encoded),
                            Stream1 = Stream#h3_stream{
                                status = Status,
                                headers = AllHeaders,
                                frame_state = expecting_data
                            },
                            send_push_headers(
                                QuicConn, StreamId, HeadersFrame, PushId, Stream1, State2
                            );
                        {error, _} = Error ->
                            Error
                    end;
                error ->
                    {error, unknown_push_id}
            end
    end.

%% A HEAD, 204 or 304 pushed response ends on its HEADERS, as on a request stream.
send_push_headers(QuicConn, StreamId, HeadersFrame, PushId, Stream1, State) ->
    #h3_stream{method = Method, status = Status} = Stream1,
    NoContent = no_content_status(Method, Status),
    case quic:send_data(QuicConn, StreamId, HeadersFrame, NoContent) of
        ok when NoContent ->
            State1 = State#state{push_streams = maps:remove(PushId, State#state.push_streams)},
            {ok, remember_no_content({push, PushId}, State1)};
        ok ->
            PushStreams = maps:put(PushId, {StreamId, Stream1}, State#state.push_streams),
            {ok, State#state{push_streams = PushStreams}};
        {error, Reason} ->
            {error, Reason, State}
    end.

%% Send data on a push stream
do_send_push_data(
    PushId,
    Data,
    Fin,
    #state{
        push_streams = PushStreams,
        quic_conn = QuicConn
    } = State
) ->
    case maps:find(PushId, PushStreams) of
        {ok, {_StreamId, #h3_stream{status = Status}}} when not is_integer(Status); Status < 200 ->
            %% RFC 9114 Section 4.1: no DATA ahead of the final response.
            {error, no_final_response};
        {ok, {StreamId, Stream}} ->
            DataFrame = quic_h3_frame:encode_data(Data),
            case quic:send_data(QuicConn, StreamId, DataFrame, Fin) of
                ok ->
                    case Fin of
                        true ->
                            %% Push complete - remove from tracking
                            {ok, State#state{push_streams = maps:remove(PushId, PushStreams)}};
                        false ->
                            Stream1 = Stream#h3_stream{
                                %% Sent-side accounting; push stream is dropped on FIN.
                                body_received = Stream#h3_stream.body_received + byte_size(Data)
                            },
                            {ok, State#state{
                                push_streams = maps:put(PushId, {StreamId, Stream1}, PushStreams)
                            }}
                    end;
                {error, Reason} ->
                    {error, Reason}
            end;
        error ->
            case no_content_ended({push, PushId}, State) of
                true -> {ok, State};
                false -> {error, unknown_push_id}
            end
    end.

%%====================================================================
%% Internal: Client Push (RFC 9114 Section 4.6)
%%====================================================================

%% Set MAX_PUSH_ID (client-side)
do_set_max_push_id(
    MaxPushId,
    #state{
        local_max_push_id = OldMaxPushId,
        quic_conn = QuicConn,
        local_control_stream = ControlStream
    } = State
) ->
    %% Validate that MAX_PUSH_ID does not decrease
    case OldMaxPushId =/= undefined andalso MaxPushId < OldMaxPushId of
        true ->
            {error, max_push_id_cannot_decrease};
        false ->
            %% Send MAX_PUSH_ID frame on control stream
            MaxPushIdFrame = quic_h3_frame:encode_max_push_id(MaxPushId),
            case quic:send_data(QuicConn, ControlStream, MaxPushIdFrame, false) of
                ok ->
                    {ok, State#state{local_max_push_id = MaxPushId}};
                {error, Reason} ->
                    {error, Reason}
            end
    end.

%% Cancel a push (client-side)
do_cancel_push(
    PushId,
    #state{
        local_max_push_id = MaxPushId,
        local_cancelled_pushes = Cancelled,
        promised_pushes = Promised,
        received_pushes = Received,
        quic_conn = QuicConn,
        local_control_stream = ControlStream
    } = State
) ->
    %% Validate push ID
    case MaxPushId =:= undefined orelse PushId > MaxPushId of
        true ->
            %% Invalid push ID - just ignore
            State;
        false ->
            %% Send CANCEL_PUSH on control stream
            CancelPushFrame = quic_h3_frame:encode_cancel_push(PushId),
            quic:send_data(QuicConn, ControlStream, CancelPushFrame, false),
            %% Update state
            (ignore_push_stream(PushId, State))#state{
                local_cancelled_pushes = sets:add_element(PushId, Cancelled),
                promised_pushes = maps:remove(PushId, Promised),
                received_pushes = maps:remove(PushId, Received)
            }
    end.

%% RFC 9114 Section 7.2.3: the client aborts reading a push stream it has
%% cancelled.
stop_push_stream(PushId, #state{received_pushes = Received, quic_conn = QuicConn} = State) ->
    case Received of
        #{PushId := #h3_stream{id = StreamId}} ->
            _ = quic:stop_sending(QuicConn, StreamId, ?H3_REQUEST_CANCELLED),
            State;
        _ ->
            State
    end.

%% A cancelled push whose stream is already open: what still arrives on
%% the stream is ignored rather than read as the start of a new stream.
ignore_push_stream(PushId, #state{received_pushes = Received} = State) ->
    case Received of
        #{PushId := #h3_stream{id = StreamId}} ->
            State1 = maybe_send_stream_cancel(StreamId, State),
            ignore_uni_stream(StreamId, State1#state{
                stream_buffers = maps:remove(StreamId, State1#state.stream_buffers)
            });
        _ ->
            State
    end.

ignore_uni_stream(StreamId, #state{discarded_uni_streams = Discarded} = State) ->
    State#state{discarded_uni_streams = sets:add_element(StreamId, Discarded)}.

%% RFC 9204 Section 2.2.2.2: a stream given up before all its field
%% sections were read releases the peer's references to the dynamic table.
maybe_send_stream_cancel(StreamId, #state{blocked_streams = Blocked} = State) ->
    case is_map_key(StreamId, Blocked) orelse still_reading(StreamId, State) of
        true -> cancel_sections(StreamId, State);
        false -> State
    end.

cancel_sections(StreamId, #state{blocked_streams = Blocked} = State) ->
    case maps:take(StreamId, Blocked) of
        {_Entry, Rest} -> send_stream_cancel(StreamId, State#state{blocked_streams = Rest});
        error -> abandon_sections(StreamId, State)
    end.

%% A request stream whose peer half has not ended, or a push being read.
still_reading(StreamId, #state{streams = Streams, received_pushes = Pushes}) ->
    case Streams of
        #{StreamId := #h3_stream{reset = false, state = S}} ->
            (S =:= open) orelse (S =:= half_closed_local);
        _ ->
            lists:any(fun(#h3_stream{id = Id}) -> Id =:= StreamId end, maps:values(Pushes))
    end.

%% A decoder that advertised no table capacity MAY omit Stream Cancellation.
abandon_sections(StreamId, #state{local_settings = Local} = State) ->
    case maps:get(qpack_max_table_capacity, Local, 0) of
        0 -> State;
        _ -> send_stream_cancel(StreamId, State)
    end.

send_stream_cancel(_StreamId, #state{local_decoder_stream = undefined} = State) ->
    State;
send_stream_cancel(StreamId, #state{quic_conn = QuicConn, local_decoder_stream = Decoder} = State) ->
    _ = quic:send_data(QuicConn, Decoder, quic_qpack:encode_stream_cancel(StreamId), false),
    State.

%% RFC 9114 Section 5.2: a server's GOAWAY gives up the requests at or
%% above its ID; a client's names a push ID, which no blocked stream is.
cleanup_blocked_streams_on_goaway(_Id, #state{role = server} = State) ->
    State;
cleanup_blocked_streams_on_goaway(Id, #state{blocked_streams = Blocked} = State) ->
    Gone = [S || S <- maps:keys(Blocked), (S band 3) =:= 0, S >= Id],
    lists:foldl(fun maybe_send_stream_cancel/2, State, Gone).

send_goaway(
    #state{
        quic_conn = QuicConn,
        local_control_stream = ControlStream
    } = State
) ->
    Id = goaway_id_to_send(State),
    GoawayFrame = quic_h3_frame:encode_goaway(Id),
    case quic:send_data(QuicConn, ControlStream, GoawayFrame, false) of
        ok ->
            {ok, State#state{goaway_id = Id}};
        {error, Reason} ->
            {error, Reason}
    end.

%% RFC 9114 §5.2 / §7.2.6: GOAWAY identifier marks the first stream/push that
%% will NOT be processed. Server sends LastId + 4 (next client-initiated bidi),
%% or 0 when it processed no request. Client sends the next push ID it will
%% refuse.
goaway_id_to_send(#state{role = server, last_stream_id = undefined}) ->
    0;
goaway_id_to_send(#state{role = server, last_stream_id = LastId}) ->
    LastId + 4;
goaway_id_to_send(#state{role = client, last_accepted_push_id = undefined}) ->
    0;
goaway_id_to_send(#state{role = client, last_accepted_push_id = Last}) ->
    Last + 1.

%% RFC 9114 Section 7.2.6: validate GOAWAY identifier by our role (we are the
%% receiver). A client receives a stream ID (client-initiated bidi, rem 4 =:= 0);
%% a server receives a push ID.
validate_goaway_id(client, Id) when Id rem 4 =:= 0 -> ok;
validate_goaway_id(client, _Id) -> {error, <<"GOAWAY stream ID not client-initiated bidi">>};
validate_goaway_id(server, _Id) -> ok.

send_encoder_instructions(
    #state{
        quic_conn = QuicConn,
        local_encoder_stream = EncoderStream,
        qpack_encoder = Encoder
    } = State
) ->
    Instructions = quic_qpack:get_encoder_instructions(Encoder),
    case Instructions of
        <<>> ->
            {ok, State};
        _ ->
            case quic:send_data(QuicConn, EncoderStream, Instructions, false) of
                ok ->
                    Encoder1 = quic_qpack:clear_encoder_instructions(Encoder),
                    {ok, State#state{qpack_encoder = Encoder1}};
                {error, _} = Error ->
                    Error
            end
    end.

%%====================================================================
%% Internal: Helpers
%%====================================================================

%% Send Section Acknowledgment on decoder stream (RFC 9204 Section 4.4.1),
%% for a field section whose Required Insert Count is not zero. The count
%% is the section's first prefixed integer, and zero is encoded as zero.
send_section_ack(_StreamId, <<0, _/binary>>, State) ->
    State;
send_section_ack(
    StreamId,
    _HeaderBlock,
    #state{
        quic_conn = QuicConn,
        local_decoder_stream = DecoderStream,
        qpack_decoder = Decoder
    } = State
) when DecoderStream =/= undefined ->
    MaxCapacity = quic_qpack:get_dynamic_capacity(Decoder),
    case MaxCapacity > 0 of
        true ->
            %% Dynamic table in use, send Section Ack
            Ack = quic_qpack:encode_section_ack(StreamId),
            quic:send_data(QuicConn, DecoderStream, Ack, false),
            State;
        false ->
            %% No dynamic table, peer can't use dynamic entries, no ack needed
            State
    end;
send_section_ack(_StreamId, _HeaderBlock, State) ->
    %% Decoder stream not yet established
    State.

%% Apply peer SETTINGS to QPACK encoder and connection state (RFC 9114 Section 7.2.4.1)
apply_peer_settings(Settings, #state{qpack_encoder = Encoder} = State) ->
    %% 1. QPACK encoder configuration
    %% Set encoder dynamic table capacity based on peer's advertised max.
    %% NOTE: The QPACK encoder (quic_qpack.erl) only references entries that
    %% have been acknowledged by the peer (via Known Received Count). New entries
    %% are added to the table and encoder instructions are sent, but we encode
    %% as literals until the peer acknowledges receipt. This avoids the cross-stream
    %% ordering issue where HEADERS might arrive before encoder instructions.
    MaxCapacity = maps:get(qpack_max_table_capacity, Settings, 0),
    Encoder1 = quic_qpack:set_peer_max_capacity(MaxCapacity, Encoder),

    %% 2. Max field section size - store for header block validation. Cap
    %% the peer-advertised value at our local frame ceiling so an attacker
    %% cannot inflate per-block memory budgets via SETTINGS.
    MaxFieldSectionSize = min(
        maps:get(max_field_section_size, Settings, ?H3_DEFAULT_MAX_FIELD_SECTION_SIZE),
        ?H3_MAX_FRAME_SIZE
    ),

    %% 3. QPACK blocked streams limit
    MaxBlockedStreams = maps:get(qpack_blocked_streams, Settings, 0),

    %% 4. Connect protocol enabled (RFC 9220)
    ConnectEnabled = maps:get(enable_connect_protocol, Settings, 0) =:= 1,

    %% 5. H3 DATAGRAM (RFC 9297). Value must be 0 or 1; anything else is
    %% a SETTINGS_ERROR. A peer advertising h3_datagram = 1 without a
    %% non-zero QUIC max_datagram_frame_size is also an error.
    H3DatagramEnabled =
        case maps:find(h3_datagram, Settings) of
            {ok, 0} ->
                false;
            {ok, 1} ->
                validate_peer_h3_datagram(State);
            {ok, _Other} ->
                throw({connection_error, ?H3_SETTINGS_ERROR, <<"invalid h3_datagram">>});
            error ->
                false
        end,

    %% Send any encoder instructions generated by capacity change
    State1 = State#state{
        qpack_encoder = Encoder1,
        peer_max_field_section_size = MaxFieldSectionSize,
        peer_max_blocked_streams = MaxBlockedStreams,
        peer_connect_enabled = ConnectEnabled,
        peer_h3_datagram_enabled = H3DatagramEnabled
    },
    %% Refused instructions stay buffered and go out with the next flush.
    case send_encoder_instructions(State1) of
        {ok, State2} -> State2;
        {error, _} -> State1
    end.

%% RFC 9297 §2.1: peer SETTINGS_H3_DATAGRAM = 1 requires non-zero
%% max_datagram_frame_size on the QUIC connection. Return `true' when
%% the precondition holds, otherwise raise H3_SETTINGS_ERROR. Takes
%% the peer's QUIC transport parameters, as quic:get_peer_transport_params/1
%% returns them, so the check can be unit-tested without a live
%% connection. Without them, datagrams stay off.
validate_peer_h3_datagram_with({error, _}) ->
    false;
validate_peer_h3_datagram_with(PeerParams) ->
    case peer_supports_datagrams(PeerParams) of
        true ->
            true;
        false ->
            throw(
                {connection_error, ?H3_SETTINGS_ERROR,
                    <<"h3_datagram without max_datagram_frame_size">>}
            )
    end.

validate_peer_h3_datagram(#state{quic_conn = QuicConn}) ->
    validate_peer_h3_datagram_with(quic:get_peer_transport_params(QuicConn)).

%% RFC 9221 Section 3: the peer advertised a non-zero max_datagram_frame_size.
peer_supports_datagrams({ok, #{max_datagram_frame_size := Max}}) -> Max > 0;
peer_supports_datagrams(_) -> false.

%% RFC 9297 §2.1 inbound datagram. Peel the quarter-stream-id varint
%% and deliver the payload tagged with the full stream id to the owner.
%% Datagrams for unknown streams, or streams whose receive side is closed,
%% are dropped silently.
%%
%% A datagram that does not decode, or whose quarter stream id is above
%% 2^60-1 — a client-initiated bidirectional stream id divided by four
%% is the largest legal value — is malformed, and §2.1 makes that an
%% H3 connection error of type H3_DATAGRAM_ERROR, not a silent drop.
deliver_h3_datagram(Data, #state{owner = Owner} = State) ->
    case decode_h3_datagram(Data) of
        {ok, StreamId, Payload} ->
            %% Dropped once the stream's receive side is closed, and while
            %% the owner is behind, as QUIC does for its own owner.
            case still_reading(StreamId, State) andalso not owner_behind(State) of
                true ->
                    Owner ! {quic_h3, self(), {datagram, StreamId, Payload}},
                    {ok, State};
                false ->
                    {ok, State}
            end;
        error ->
            %% RFC 9297 §2.1: a malformed HTTP/3 datagram is a
            %% connection error. handle_connection_error/2 returns the
            %% gen_statem action that notifies the owner, closes the
            %% QUIC connection and moves to closing, the way every
            %% other H3 connection error is raised here.
            {action,
                handle_connection_error(
                    {connection_error, ?H3_DATAGRAM_ERROR, <<"malformed HTTP/3 datagram">>},
                    State
                )}
    end.

%% RFC 9297 §2.1: the Quarter Stream ID field is a varint, and a value
%% above 2^60-1 cannot name a stream (the largest stream id is 2^62-4,
%% a client-initiated bidirectional one, and the field carries it
%% divided by four). Anything larger is maliciously large.
-define(H3_MAX_QUARTER_STREAM_ID, (1 bsl 60) - 1).

decode_h3_datagram(Bin) ->
    try
        case quic_varint:decode(Bin) of
            {QSID, Rest} when QSID =< ?H3_MAX_QUARTER_STREAM_ID ->
                {ok, QSID bsl 2, Rest};
            _ ->
                error
        end
    catch
        _:_ -> error
    end.

%% RFC 9297 §2.1 outbound. Caller provides the request stream id; we
%% prepend QSID = StreamId bsr 2 and hand the framed bytes to the QUIC
%% DATAGRAM send path. Errors from the QUIC layer (datagrams_not_supported,
%% datagram_too_large, datagram_too_large_for_path, congestion_limited)
%% bubble up unchanged.
h3_send_datagram(StreamId, Data, State) ->
    case h3_datagrams_live(State) of
        false ->
            {error, h3_datagrams_disabled};
        true ->
            case live_stream(StreamId, State#state.streams) of
                error ->
                    {error, unknown_stream};
                {ok, _} ->
                    QSID = quic_varint:encode(StreamId bsr 2),
                    Framed = <<QSID/binary, (iolist_to_binary(Data))/binary>>,
                    quic:send_datagram(State#state.quic_conn, Framed)
            end
    end.

h3_datagrams_live(#state{h3_datagram_enabled = L, peer_h3_datagram_enabled = R}) ->
    L andalso R.

%% Apply RFC 9218 priority to underlying QUIC stream
apply_stream_priority(_StreamId, _Stream, #state{quic_conn = undefined}) ->
    ok;
apply_stream_priority(StreamId, Stream, #state{quic_conn = QuicConn}) ->
    #h3_stream{urgency = Urgency, incremental = Incremental} = Stream,
    %% Set QUIC stream priority - ignore errors (stream might be closed)
    _ = quic:set_stream_priority(QuicConn, StreamId, Urgency, Incremental),
    ok.

%% Handle PRIORITY_UPDATE frame payload (RFC 9218 Section 7)
%% Payload format: Prioritized Element ID (varint) + Priority Field Value (rest)
handle_priority_update_frame(Payload, #state{streams = Streams} = State) ->
    case decode_priority_update_payload(Payload) of
        {ok, StreamId, _} when (StreamId band 3) =/= 0 ->
            %% RFC 9218 Section 7.2: it MUST name a request stream.
            {error,
                {connection_error, ?H3_ID_ERROR, <<"PRIORITY_UPDATE for a non-request stream">>}};
        {ok, StreamId, PriorityFieldValue} ->
            case maps:find(StreamId, Streams) of
                {ok, Stream} ->
                    {Urgency, Incremental} = parse_priority_field_value(PriorityFieldValue),
                    Stream1 = Stream#h3_stream{urgency = Urgency, incremental = Incremental},
                    apply_stream_priority(StreamId, Stream1, State),
                    {ok, State#state{streams = maps:put(StreamId, Stream1, Streams)}};
                error ->
                    %% Stream doesn't exist - ignore per RFC 9218 §7
                    {ok, State}
            end;
        {error, Reason} ->
            {error, {connection_error, ?H3_FRAME_ERROR, Reason}}
    end.

%% RFC 9218 §7: PRIORITY_UPDATE payload = Prioritized Element ID (varint) +
%% Priority Field Value (bytes). The varint MUST decode successfully; the
%% value bytes are forgiving (parsed as Structured Fields per §5).
decode_priority_update_payload(Payload) ->
    try quic_varint:decode(Payload) of
        {ElementId, FieldValue} -> {ok, ElementId, FieldValue}
    catch
        _:_ -> {error, <<"malformed PRIORITY_UPDATE payload">>}
    end.

%% RFC 9218 §7.2: PRIORITY_UPDATE targeting a push stream. Server-side only;
%% client sends it to reprioritize a push stream.
handle_priority_update_push_frame(Payload, #state{role = server, push_streams = Pushes} = State) ->
    case decode_priority_update_payload(Payload) of
        {ok, PushId, _} when PushId >= State#state.next_push_id ->
            %% RFC 9218 Section 7.2: it MUST name a promised push.
            {error, {connection_error, ?H3_ID_ERROR, <<"PRIORITY_UPDATE for an unpromised push">>}};
        {ok, PushId, PriorityFieldValue} ->
            case maps:find(PushId, Pushes) of
                {ok, {StreamId, Stream}} ->
                    {Urgency, Incremental} = parse_priority_field_value(PriorityFieldValue),
                    Stream1 = Stream#h3_stream{urgency = Urgency, incremental = Incremental},
                    apply_stream_priority(StreamId, Stream1, State),
                    {ok, State#state{push_streams = Pushes#{PushId => {StreamId, Stream1}}}};
                error ->
                    %% Push ID unknown - ignore per RFC 9218
                    {ok, State}
            end;
        {error, Reason} ->
            {error, {connection_error, ?H3_FRAME_ERROR, Reason}}
    end;
handle_priority_update_push_frame(_Payload, #state{role = client}) ->
    {error, {connection_error, ?H3_FRAME_UNEXPECTED, <<"PRIORITY_UPDATE from server">>}}.

%% Parse RFC 9218 Priority Field Value (Structured Fields format)
%% Same format as Priority header: "u=N, i" or just parameters
parse_priority_field_value(<<>>) ->
    %% Default values
    {3, false};
parse_priority_field_value(Value) ->
    parse_priority_header(Value).

maybe_transition_connected(#state{settings_received = true} = State) ->
    {next_state, connected, State};
maybe_transition_connected(State) ->
    {keep_state, State}.

%% Two test modules build a #state{} by writing the tuple out by hand,
%% because the record is private to this module. This lets them check the
%% shape still matches, instead of silently shifting every field after a
%% new one.
-ifdef(TEST).
state_record_size() ->
    record_info(size, state).
-endif.

%% Every way into `closing' records why, because the enter clause is the
%% only place the owner is told and it has nothing else to go on.
%% close/2: the peer sees ErrorCode, the owner a normal close.
close_with_code(ErrorCode, #state{quic_conn = QuicConn} = State) ->
    quic:safe_close(QuicConn, ErrorCode, <<>>),
    close_with(normal, State).

close_with(Reason, State) ->
    {next_state, closing, State#state{
        close_reason = Reason,
        deferred_requests = [],
        held_streams = #{},
        held_bytes = 0
    }}.

tell_peer_goaway(#state{owner = Owner, peer_goaway_id = Id}) ->
    Owner ! {quic_h3, self(), {goaway, Id}}.

%% No request is left, but closing drops what QUIC still has to send or to
%% send again (RFC 9000 Section 10.2), so the close waits for `fins_acked'.
maybe_close_if_drained(#state{streams = Streams, quic_conn = QuicConn} = State) ->
    _ = map_size(Streams) =:= 0 andalso quic_connection:notify_fins_acked(QuicConn),
    {keep_state, State}.

handle_connection_error(
    {connection_error, ErrorCode, Reason}, #state{quic_conn = QuicConn, owner = Owner} = State
) ->
    %% Some call sites forward a non-binary decode reason; quic:close/3
    %% requires a binary phrase, so coerce before sending CONNECTION_CLOSE.
    Phrase = reason_phrase(Reason),
    Owner ! {quic_h3, self(), {error, ErrorCode, Phrase}},
    quic:safe_close(QuicConn, ErrorCode, Phrase),
    close_with({h3_error, ErrorCode, Phrase}, stop_request_handlers(State)).

reason_phrase(Reason) when is_binary(Reason) ->
    Reason;
reason_phrase(Reason) ->
    try
        iolist_to_binary(Reason)
    catch
        _:_ -> iolist_to_binary(io_lib:format("~0p", [Reason]))
    end.

%% A stream this side resets is as dead to the application as one the peer
%% reset, so it is reported the same way and the handler goes with it. The
%% peer hears the RESET_STREAM; without this the local caller heard nothing
%% and waited out its own timeout.
reset_request_stream(StreamId, ErrorCode, #state{quic_conn = QuicConn} = State) ->
    quic:reset_stream(QuicConn, StreamId, ErrorCode),
    State1 = maybe_send_stream_cancel(StreamId, State),
    report_local_reset(StreamId, ErrorCode, State1).

report_local_reset(StreamId, ErrorCode, State) ->
    case is_request_stream(StreamId, State) of
        true ->
            notify_stream(StreamId, {stream_reset, StreamId, ErrorCode}, State),
            do_unset_stream_handler(StreamId, State);
        false ->
            State
    end.

%% RESET_STREAM or RESET_STREAM_AT from the peer: clean up, then tell
%% whoever waits on a request stream. Claimed streams were told already.
handle_peer_reset(StreamId, ErrorCode, FinalSize, State0) ->
    State = stop_unless_reset_here(
        StreamId, {stream_reset, StreamId, ErrorCode}, drop_held_stream(StreamId, State0)
    ),
    case handle_stream_closed(StreamId, ErrorCode, FinalSize, State) of
        {ok, State1} ->
            case is_request_stream(StreamId, State) andalso not locally_reset(StreamId, State) of
                true ->
                    notify_stream(StreamId, {stream_reset, StreamId, ErrorCode}, State1),
                    {keep_state, do_unset_stream_handler(StreamId, State1)};
                false ->
                    {keep_state, State1}
            end;
        {error, Reason} ->
            handle_connection_error(Reason, State)
    end.

%% The QUIC layer has answered with RESET_STREAM; the writer is told to stop.
handle_peer_stop_sending(StreamId, ErrorCode, #state{owner = Owner, streams = Streams} = State) ->
    case claimed_stream_direction(StreamId, State) of
        {ok, Direction} ->
            Owner !
                {quic_h3, self(), {stream_type_stop_sending, Direction, StreamId, ErrorCode}},
            State;
        error when (StreamId band 2) =/= 0 ->
            State;
        error when is_map_key(StreamId, Streams) ->
            stop_request_stream(StreamId, ErrorCode, map_get(StreamId, Streams), State);
        error ->
            stop_unread_stream(StreamId, ErrorCode, State)
    end.

%% RFC 9114 Section 4.1.1: the client wants no response, but can go on
%% sending the request, so only our half of the stream is over.
stop_request_stream(StreamId, ErrorCode, #h3_stream{reset = true}, State) ->
    notify_stream(StreamId, {stop_sending, StreamId, ErrorCode}, State),
    State;
stop_request_stream(StreamId, ErrorCode, Stream, State) ->
    State1 = State#state{
        pending_response_headers = maps:remove(StreamId, State#state.pending_response_headers)
    },
    Stopped = stop_response(StreamId, ErrorCode, Stream, State1),
    State2 =
        case undispatched(StreamId, Stream, State1) of
            true ->
                State1;
            false ->
                Event = {stop_sending, StreamId, ErrorCode},
                notify_stream(StreamId, Event, State1),
                stop_request_handler(StreamId, Event, State1)
        end,
    case Stopped#h3_stream.flow =:= abandoned andalso body_started(Stopped) of
        true ->
            Fin = held_fin(StreamId, State2),
            {Closed, State3} = abandon_reading(StreamId, Fin, Stopped, State2),
            store_stream(StreamId, Closed, State3);
        false ->
            store_stream(StreamId, Stopped, State2)
    end.

stop_response(_StreamId, undefined, Stream, _State) ->
    Stream;
stop_response(StreamId, ErrorCode, Stream, State) ->
    Stream1 = close_half(local, Stream#h3_stream{stopped = ErrorCode}),
    case has_reader(StreamId, State) of
        true -> Stream1;
        false -> Stream1#h3_stream{flow = abandoned}
    end.

%% With a request handler configured, a stopped request has a reader only
%% if a process registered for its stream before the stop, or the owner
%% reads the bodies.
has_reader(StreamId, State) ->
    body_reader(StreamId, State) =/= none orelse get(h3_handler) =:= undefined.

%% A request nobody was told of yet: its HEADERS are not in or not decoded,
%% or it waits for SETTINGS. dispatch_request/4 passes the stop on.
undispatched(StreamId, #h3_stream{frame_state = FrameState}, #state{role = server} = State) ->
    FrameState =:= expecting_headers orelse
        lists:keymember(StreamId, 1, State#state.deferred_requests);
undispatched(_StreamId, _Stream, _State) ->
    false.

%% No request and no claim: a stream not read from yet, or one already
%% finished here, whose owner is told as before.
stop_unread_stream(StreamId, ErrorCode, #state{unread_streams = Unread} = State) ->
    case Unread of
        #{StreamId := _} ->
            State#state{unread_streams = Unread#{StreamId := {stopped, ErrorCode}}};
        #{} ->
            notify_stream(StreamId, {stop_sending, StreamId, ErrorCode}, State),
            State
    end.

%% A stream this side reset had its handler stopped then, or was
%% cancelled by the application, which keeps its handler; a finished
%% one keeps it too.
stop_unless_reset_here(StreamId, Reason, State) ->
    case live_stream(StreamId, State#state.streams) of
        {ok, _} -> stop_request_handler(StreamId, Reason, State);
        error -> State
    end.

%% Reset by this side, which reported it then.
locally_reset(StreamId, #state{streams = Streams}) ->
    case Streams of
        #{StreamId := #h3_stream{reset = true}} -> true;
        _ -> false
    end.

is_request_stream(StreamId, State) ->
    ((StreamId band 2) =:= 0) andalso (claimed_stream_direction(StreamId, State) =:= error).

%% To the stream's registered handler if it has one, else the owner.
notify_stream(StreamId, Event, #state{stream_handlers = Handlers, owner = Owner}) ->
    Target =
        case maps:find(StreamId, Handlers) of
            {ok, {HandlerPid, _MonRef}} -> HandlerPid;
            error -> Owner
        end,
    Target ! {quic_h3, self(), Event}.

%% Forward a session ticket from the QUIC layer to the H3 owner.
%% RFC 9846 Section 4.7.1: tickets may be issued at any time post-handshake;
%% consumers need this to populate per-origin session caches.
%% A server may send any number: an owner that is behind does without.
forward_session_ticket(T, #state{owner = Owner} = State) ->
    _ = [Owner ! {quic_h3, self(), {session_ticket, T}} || not owner_behind(State)],
    ok.

%% Option notify_peer_address. Stream events that wait for the connection
%% come after it, so a request never precedes the address it came from. A
%% peer can move with every packet, so an owner behind on its mailbox is
%% told once it has caught up, of the latest address only.
tell_peer_address(_Old, Known, #state{untold_address = {Known, _}} = State) ->
    {keep_state, State#state{untold_address = undefined}};
tell_peer_address(Old, New, #state{owner = Owner, untold_address = Untold} = State) ->
    {Known, Retry} =
        case Untold of
            undefined -> {Old, [{{timeout, peer_address}, ?CREDIT_RETRY_MS, retry}]};
            %% The timer runs already.
            {K, _} -> {K, []}
        end,
    case owner_behind(State) of
        true ->
            {keep_state, State#state{untold_address = {Known, New}}, Retry};
        false ->
            Owner ! {quic_h3, self(), {peer_address_changed, Known, New}},
            {keep_state, State#state{untold_address = undefined}}
    end.

retry_peer_address(#state{untold_address = {Known, New}} = State) ->
    tell_peer_address(Known, New, State#state{untold_address = undefined});
retry_peer_address(_State) ->
    keep_state_and_data.

%% The QUIC connection only sees how far behind this process is.
owner_behind(#state{owner = Owner, max_owner_queue = Max}) ->
    quic_connection:mailbox_over(Owner, Max).

%% Forward an early_data_rejected notification from the QUIC layer to
%% the H3 owner and drop the affected streams. RFC 9001 Section 4.6.2.
%% The IDs are given out again, so nothing may be left of these streams.
forward_early_data_rejected(StreamIds, #state{owner = Owner} = State0) ->
    Rejected = rejected_ids_list(StreamIds),
    State = lists:foldl(fun forget_watchers/2, State0, Rejected),
    Owner ! {quic_h3, self(), {early_data_rejected, StreamIds}},
    State1 = State#state{streams = maps:without(Rejected, State#state.streams)},
    Keep = fun(StreamId) ->
        case lists:member(StreamId, Rejected) of
            true -> undefined;
            false -> StreamId
        end
    end,
    Control = Keep(State#state.local_control_stream),
    State1#state{
        settings_sent = State#state.settings_sent andalso Control =/= undefined,
        local_control_stream = Control,
        local_encoder_stream = Keep(State#state.local_encoder_stream),
        local_decoder_stream = Keep(State#state.local_decoder_stream)
    }.

rejected_ids_list(L) when is_list(L) -> L;
rejected_ids_list(S) -> sets:to_list(S).

invoke_handler(Conn, StreamId, Method, Path, Headers) ->
    case get(h3_handler) of
        undefined ->
            ok;
        Fun when is_function(Fun, 5) ->
            %% Spawn to avoid blocking the connection process
            spawn(fun() ->
                try
                    Fun(Conn, StreamId, Method, Path, Headers)
                catch
                    Class:Reason:Stack ->
                        error_logger:error_msg(
                            "HTTP/3 handler error: ~p:~p~n~p~n",
                            [Class, Reason, Stack]
                        )
                end
            end);
        Module when is_atom(Module) ->
            spawn(fun() ->
                try
                    Module:handle_request(Conn, StreamId, Method, Path, Headers)
                catch
                    Class:Reason:Stack ->
                        error_logger:error_msg(
                            "HTTP/3 handler error: ~p:~p~n~p~n",
                            [Class, Reason, Stack]
                        )
                end
            end)
    end.
