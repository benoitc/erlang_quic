%%% -*- erlang -*-
%%%
%%% HTTP/3 public API (RFC 9114)
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @doc HTTP/3 client and server API.
%%%
%%% This module provides the public interface for HTTP/3 connections
%%% built on top of QUIC transport.
%%%
%%% == Client Usage ==
%%%
%%% ```
%%% %% Connect to an HTTP/3 server
%%% {ok, Conn} = quic_h3:connect("example.com", 443),
%%%
%%% %% Send a request
%%% Headers = [
%%%     {<<":method">>, <<"GET">>},
%%%     {<<":scheme">>, <<"https">>},
%%%     {<<":path">>, <<"/">>},
%%%     {<<":authority">>, <<"example.com">>}
%%% ],
%%% {ok, StreamId} = quic_h3:request(Conn, Headers),
%%%
%%% %% Receive response (async messages to owner)
%%% receive
%%%     {quic_h3, Conn, {response, StreamId, Status, RespHeaders}} ->
%%%         io:format("Status: ~p~n", [Status])
%%% end,
%%%
%%% %% Close connection
%%% ok = quic_h3:close(Conn).
%%% '''
%%%
%%% == Server Usage ==
%%%
%%% ```
%%% %% Start an HTTP/3 server
%%% {ok, _} = quic_h3:start_server(my_server, 4433, #{
%%%     cert => CertDer,
%%%     key => KeyTerm,
%%%     handler => fun handle_request/5
%%% }),
%%%
%%% %% Handler function
%%% handle_request(Conn, StreamId, Method, Path, Headers) ->
%%%     quic_h3:send_response(Conn, StreamId, 200, [{<<"content-type">>, <<"text/plain">>}]),
%%%     quic_h3:send_data(Conn, StreamId, <<"Hello, HTTP/3!">>, true).
%%% '''
%%%
%%% == Responses without content ==
%%%
%%% A final response to HEAD, and any 204 or 304, has no content
%%% (RFC 9110 Section 6.4.1). `send_response/4' sends it at once with the
%%% end of the stream, and `respond/5' sends no body. A body or trailers
%%% offered after it are dropped: `send_data/4' and `send_trailers/3'
%%% return `ok' and send nothing.
%%%
%%% ```
%%% handle_request(Conn, StreamId, <<"HEAD">>, _Path, _Headers) ->
%%%     ok = quic_h3:send_response(Conn, StreamId, 200, [{<<"content-length">>, <<"1024">>}]);
%%% handle_request(Conn, StreamId, _Method, _Path, _Headers) ->
%%%     ok = quic_h3:send_response(Conn, StreamId, 204, []).
%%% '''
%%%
%%% Notes:
%%% <ul>
%%%   <li>A 1xx never ends the stream. Send it with `send_response/4';
%%%       `respond/5' returns `{error, informational_status}'.</li>
%%%   <li>`send_data/4' and `send_trailers/3' before a final response, with
%%%       nothing or only a 1xx sent, return `{error, no_final_response}'
%%%       (RFC 9114 Section 4.1).</li>
%%%   <li>Status 101 returns `{error, status_101_forbidden}': HTTP/3 has no
%%%       101 (RFC 9114 Section 4.5).</li>
%%%   <li>Content-Length is removed from a 1xx and a 204 (RFC 9110
%%%       Section 8.6). A 304 and a HEAD response keep it.</li>
%%%   <li>Pushed responses follow the same rules with `send_push_response/4'
%%%       and `send_push_data/4'.</li>
%%%   <li>As a client, DATA with content on a response without content
%%%       resets the stream with H3_MESSAGE_ERROR, and none of it is
%%%       delivered. A 101 received is reset the same way.</li>
%%% </ul>
%%%
%%% == Serving HTTP/3 beside other protocols ==
%%%
%%% Use `accept/2' when one QUIC listener serves HTTP/3 and other
%%% protocols, told apart by ALPN. Start the listener with
%%% `quic:start_server/3' and an `alpn_handler', and start HTTP/3 from it
%%% for the connections that negotiated `h3'. Pass `owner': inside the
%%% hook the caller is the QUIC connection process, which is the default.
%%%
%%% ```
%%% {ok, _} = quic:start_server(my_server, 4433, #{
%%%     cert => CertDer,
%%%     key => KeyTerm,
%%%     alpn => [<<"h3">>, <<"myproto">>],
%%%     stream_reset_final_size => true,
%%%     alpn_handler => fun
%%%         (Conn, <<"h3">>) ->
%%%             quic_h3:accept(Conn, #{handler => fun handle_request/5, owner => Router});
%%%         (Conn, <<"myproto">>) ->
%%%             {ok, spawn(fun() -> myproto:loop(Conn) end)}
%%%     end
%%% }).
%%% '''
%%%
%%% `start_server/3' sets four QUIC options that `accept/2' cannot, since
%%% the listener already runs. Set them on the listener yourself:
%%% `stream_reset_final_size => true', `notify_streams_available => true'
%%% when you pass it to `accept/2', `notify_peer_address => true' to
%%% receive `peer_address_changed', and `max_datagram_frame_size' (for
%%% example 65535) when you pass `h3_datagram_enabled => true'.
%%%
%%% == Server Push (RFC 9114 Section 4.6) ==
%%%
%%% Server push allows a server to pre-emptively send resources to a client.
%%%
%%% Server side:
%%% ```
%%% %% In request handler, push associated resources
%%% {ok, PushId} = quic_h3:push(Conn, StreamId, [
%%%     {<<":method">>, <<"GET">>},
%%%     {<<":scheme">>, <<"https">>},
%%%     {<<":authority">>, <<"example.com">>},
%%%     {<<":path">>, <<"/style.css">>}
%%% ]),
%%% ok = quic_h3:send_push_response(Conn, PushId, 200,
%%%     [{<<"content-type">>, <<"text/css">>}]),
%%% ok = quic_h3:send_push_data(Conn, PushId, CssBody, true).
%%% '''
%%%
%%% Client side:
%%% ```
%%% %% Enable push after connecting
%%% ok = quic_h3:set_max_push_id(Conn, 10),
%%%
%%% %% Handle push notifications
%%% receive
%%%     {quic_h3, Conn, {push_promise, PushId, ReqStreamId, Headers}} ->
%%%         %% Server announced it will push this resource
%%%         ok;
%%%     {quic_h3, Conn, {push_response, PushId, Status, Headers}} ->
%%%         %% Push response headers received
%%%         ok;
%%%     {quic_h3, Conn, {push_data, PushId, Data, Fin}} ->
%%%         %% Push response data received
%%%         ok
%%% end.
%%% '''
%%%
%%%
%%% == Reset streams and their final size ==
%%%
%%% A stream claimed by a `stream_type_handler' that the peer resets is
%%% reported as `{stream_type_reset, Dir, StreamId, ErrorCode}'. With the
%%% `stream_reset_final_size => true' option it is reported as
%%% `{stream_type_reset, Dir, StreamId, ErrorCode, FinalSize}' instead,
%%% `FinalSize' being the final size from the peer's RESET_STREAM or
%%% RESET_STREAM_AT (RFC 9000 Section 4.5). A WebTransport session needs it
%%% to count the stream's bytes against WT_MAX_DATA (draft-ietf-webtrans-
%%% http3-17 Section 5.4), since the bytes it never received count on the
%%% peer's side.
%%%
%%% == Waiting for a stream ==
%%%
%%% `request/2,3' returns `{error, stream_limit}' when the server allows no
%%% more requests at once. With the `notify_streams_available => true'
%%% option, the owner then receives
%%% `{quic_h3, Conn, {streams_available, bidi}}' once a request would open
%%% again, one message per refusal, instead of having to poll. After a
%%% GOAWAY was sent or received no new request opens, so a refused request
%%% is not told then.
%%%
%%% The same holds for the streams the owner opens itself:
%%% `open_bidi_stream/2' and `open_uni_stream/2' refused with
%%% `stream_limit' are followed by `{streams_available, bidi}' or
%%% `{streams_available, uni}', also after GOAWAY, since a WebTransport
%%% session keeps opening streams while it drains.
%%% @end

-module(quic_h3).

%% Client API
-export([
    connect/2,
    connect/3,
    request/2,
    request/3,
    open_bidi_stream/1,
    open_bidi_stream/2,
    open_bidi_stream/3,
    open_uni_stream/2,
    wait_connected/2
]).

%% Shared API (client and server)
-export([
    send_data/3,
    send_data/4,
    send_trailers/3,
    cancel/2,
    cancel/3,
    goaway/1,
    close/1,
    close/2,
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

%% Server API
-export([
    start_server/3,
    accept/2,
    stop_server/1,
    send_response/4,
    respond/5
]).

%% Server Push API (RFC 9114 Section 4.6)
-export([
    push/3,
    send_push_response/4,
    send_push_data/4
]).

%% Client Push API
-export([
    set_max_push_id/2,
    cancel_push/2
]).

%% Internal callbacks
-export([
    h3_connection_handler/2
]).

%% Query API
-export([
    get_settings/1,
    get_peer_settings/1,
    get_quic_conn/1,
    early_data_accepted/1
]).

%% Types
-export_type([
    conn/0,
    stream_id/0,
    headers/0,
    status/0,
    error_code/0,
    connect_opts/0,
    server_opts/0,
    accept_opts/0,
    push_id/0,
    stream_claim/0
]).

-include("quic.hrl").
-include("quic_h3.hrl").

%%====================================================================
%% Types
%%====================================================================

-type conn() :: pid().
-type stream_id() :: non_neg_integer().
-type push_id() :: non_neg_integer().
%% `{Name, Value, never_indexed}' marks a field the QPACK encoder must
%% send as a never-indexed literal (RFC 9204 Section 7.1.3). You can send
%% it on any connection; you receive it only with `qpack_never_indexed'.
-type headers() :: [{binary(), binary()} | {binary(), binary(), never_indexed}].
-type status() :: 100..599.
-type error_code() :: non_neg_integer().

%% `claim' and `{claim, #{flow_control => auto}}' credit the stream as its
%% data is delivered; `{claim, #{flow_control => manual}}' only as the
%% owner consumes it with consume/3. Any other result ignores the stream.
-type stream_claim() :: claim | {claim, #{flow_control => auto | manual}} | ignore.
-type stream_type_handler() ::
    fun((uni | bidi, stream_id(), non_neg_integer()) -> stream_claim()).

-ifdef(TEST).
-export([test_client_quic_opts/1]).
-endif.

-type connect_opts() :: #{
    %% TLS options
    cert => binary(),
    key => term(),
    cacerts => [binary()],
    cacertfile => file:name_all(),
    verify => verify_none | verify_peer,
    %% HTTP/3 settings
    settings => map(),
    %% QUIC options
    quic_opts => map(),
    %% Extension hook for unknown uni-stream types (e.g. WebTransport).
    stream_type_handler => stream_type_handler(),
    %% Report a claimed stream's reset with its final size (see the module
    %% doc). Default false.
    stream_reset_final_size => boolean(),
    %% After a request refused with stream_limit, send
    %% {streams_available, bidi} once one can open again (see the module
    %% doc). Default false.
    notify_streams_available => boolean(),
    %% Send {peer_address_changed, OldAddr, NewAddr} each time the peer's
    %% address changes. The address may not be validated yet. Default false.
    notify_peer_address => boolean(),
    %% Deliver a field the peer sent as a never-indexed literal as
    %% {Name, Value, never_indexed}. Default false.
    qpack_never_indexed => boolean(),
    %% What the connection holds of push streams that come before their
    %% PUSH_PROMISE, with partial frames. Default 16 MiB.
    max_buffered_body => non_neg_integer()
}.

%% Runs in a process of its own for each request. With `none' the
%% connection's owner answers instead: it is sent the requests and their
%% bodies, and returns credit with consume/3.
-type request_handler() ::
    fun((conn(), stream_id(), binary(), binary(), headers()) -> any()) | module() | none.

%% Override function invoked once per newly accepted QUIC connection.
%% Keys absent from the returned map inherit the listener-wide values.
-type connection_handler_fun() ::
    fun((QuicConnPid :: pid()) -> per_connection_opts()).

-type per_connection_opts() :: #{
    owner => pid(),
    handler => request_handler(),
    request_end_stream => boolean(),
    settings => map(),
    stream_type_handler => stream_type_handler(),
    h3_datagram_enabled => boolean(),
    max_buffered_body => non_neg_integer(),
    defer_requests_until_settings => boolean(),
    stream_reset_final_size => boolean(),
    qpack_never_indexed => boolean()
}.

%% Options of accept/2: those start_server/3 applies to each connection.
-type accept_opts() :: #{
    %% Receives the connection's owner events. Default: the caller.
    owner => pid(),
    handler => request_handler(),
    request_end_stream => boolean(),
    settings => map(),
    stream_type_handler => stream_type_handler(),
    h3_datagram_enabled => boolean(),
    max_buffered_body => non_neg_integer(),
    max_owner_queue => pos_integer() | infinity,
    defer_requests_until_settings => boolean(),
    stream_reset_final_size => boolean(),
    notify_streams_available => boolean(),
    qpack_never_indexed => boolean()
}.

-type server_opts() :: #{
    %% TLS (required)
    cert := binary(),
    key := term(),
    %% Client certificates, as for quic:start_server/3: `verify' asks for one
    %% and validates it, `require_client_cert' refuses a client without one.
    %% Either needs `cacerts' or `cacertfile'.
    verify => boolean() | verify_none | verify_peer,
    require_client_cert => boolean(),
    cacerts => [binary()],
    cacertfile => file:filename_all(),
    %% Handler
    handler => request_handler(),
    %% Send the owner {request, StreamId, Method, Path, Headers, EndStream}.
    %% EndStream is true for a request without body, and no empty final
    %% data event follows it. Default false.
    request_end_stream => boolean(),
    %% HTTP/3 settings
    settings => map(),
    %% QUIC options
    quic_opts => map(),
    %% Extension hook for unknown uni-stream types (e.g. WebTransport).
    stream_type_handler => stream_type_handler(),
    %% What one connection will hold on the application's behalf, across all
    %% of its streams, while a request body waits for `set_stream_handler/3'.
    %% Default 16 MiB. A stream whose body would cross it is reset with
    %% H3_EXCESSIVE_LOAD.
    max_buffered_body => non_neg_integer(),
    %% Hold each request, and each stream a stream_type_handler would see,
    %% until the client's SETTINGS have arrived, so the handler can read
    %% them (WebTransport draft-17 §7.1). Default false.
    defer_requests_until_settings => boolean(),
    %% Report a claimed stream's reset with its final size (see the module
    %% doc). Default false.
    stream_reset_final_size => boolean(),
    %% After an open refused with stream_limit, send {streams_available, Dir}
    %% once one would succeed (see the module doc). Default false.
    notify_streams_available => boolean(),
    %% Send {peer_address_changed, OldAddr, NewAddr} each time the peer's
    %% address changes. The address may not be validated yet. Default false.
    notify_peer_address => boolean(),
    %% Deliver a field the peer sent as a never-indexed literal as
    %% {Name, Value, never_indexed}, to the owner and the handler.
    %% Default false.
    qpack_never_indexed => boolean(),
    %% Per-connection configuration override; the returned map's
    %% `owner', `handler', `stream_type_handler', `h3_datagram_enabled',
    %% `max_buffered_body', `defer_requests_until_settings',
    %% `request_end_stream',
    %% `stream_reset_final_size' and `settings' keys replace the listener-wide defaults for that single connection.
    %% Useful for spawning a dedicated router pid per H3 connection rather
    %% than sharing one global owner.
    connection_handler => connection_handler_fun()
}.

%%====================================================================
%% Client API
%%====================================================================

%% @doc Connect to an HTTP/3 server.
%%
%% Establishes a QUIC connection with ALPN "h3" and starts
%% the HTTP/3 connection layer.
%%
%% The calling process becomes the owner and will receive
%% HTTP/3 events as messages.
%% @end
-spec connect(Host, Port) -> {ok, conn()} | {error, term()} when
    Host :: binary() | string() | inet:ip_address(),
    Port :: inet:port_number().
connect(Host, Port) ->
    connect(Host, Port, #{}).

%% @doc Connect to an HTTP/3 server with options.
%%
%% Options:
%% <ul>
%%   <li>`sync' - If `true', wait for H3 connection to be established before returning.
%%                This ensures requests can be made immediately. Default: `false'.</li>
%%   <li>`connect_timeout' - Timeout in ms for sync connect. Default: 5000.</li>
%% </ul>
%%
%% When the server closes the connection while it is being set up,
%% `connect/3' returns `{error, Reason}' with the reason the connection
%% closed with, whenever the close arrives. A server that refuses the
%% client after the handshake gives
%% `{peer_closed, transport, Code, FrameType, Phrase}', for example code
%% 16#174 (certificate_required) when it asks for a client certificate and
%% gets none. Without `sync', a close that arrives once `connect/3' has
%% returned reaches the owner as `{quic_h3, Conn, {closed, Reason}}'.
%% @end
-spec connect(Host, Port, Opts) -> {ok, conn()} | {error, term()} when
    Host :: binary() | string() | inet:ip_address(),
    Port :: inet:port_number(),
    Opts :: connect_opts().
connect(Host, Port, Opts) ->
    _ = valid_max_buffered_body(maps:get(max_buffered_body, Opts, ?H3_MAX_BUFFERED_BODY)),
    HostBin = to_binary(Host),
    QuicOpts = build_client_quic_opts(HostBin, Opts),
    case quic:connect(HostBin, Port, QuicOpts, self()) of
        {ok, QuicConn} ->
            start_h3_connection(QuicConn, HostBin, Port, Opts);
        {error, Reason} ->
            {error, Reason}
    end.

start_h3_connection(QuicConn, HostBin, Port, Opts) ->
    H3Opts = maps:with(
        [
            settings,
            stream_type_handler,
            h3_datagram_enabled,
            stream_reset_final_size,
            notify_streams_available,
            qpack_never_indexed,
            max_buffered_body
        ],
        Opts
    ),
    ConnOpts = H3Opts#{max_owner_queue => owner_queue(Opts)},
    case quic_h3_connection:start_link(QuicConn, HostBin, Port, ConnOpts) of
        {ok, H3Conn} ->
            ok = quic_connection:hold_peer_streams(QuicConn, self()),
            case quic_h3_connection:take_over(QuicConn, H3Conn) of
                ok ->
                    %% Prime the H3 process so it can choose between the 0-RTT
                    %% `early_data' path and the regular `awaiting_quic' wait.
                    ok = quic_h3_connection:prime(H3Conn),
                    maybe_wait_connected(H3Conn, Opts);
                {error, _} = Error ->
                    quic:safe_close(QuicConn),
                    Error
            end;
        {error, Reason} ->
            quic:safe_close(QuicConn, 0, <<"h3 init failed">>),
            {error, Reason}
    end.

maybe_wait_connected(H3Conn, Opts) ->
    case maps:get(sync, Opts, false) of
        true ->
            Timeout = maps:get(connect_timeout, Opts, 5000),
            case wait_connected(H3Conn, Timeout) of
                ok ->
                    {ok, H3Conn};
                {error, timeout} ->
                    quic_h3:close(H3Conn),
                    {error, connect_timeout};
                {error, Reason} ->
                    quic_h3:close(H3Conn),
                    {error, Reason}
            end;
        false ->
            {ok, H3Conn}
    end.

%% @doc Send an HTTP request.
%%
%% Opens a new request stream and sends the HEADERS frame.
%% Returns the stream ID for tracking the response.
%%
%% Required pseudo-headers:
%% <ul>
%%   <li>`:method' - HTTP method (GET, POST, etc.)</li>
%%   <li>`:scheme' - URL scheme (https)</li>
%%   <li>`:path' - Request path</li>
%%   <li>`:authority' - Host authority</li>
%% </ul>
%% @end
-spec request(conn(), headers()) -> {ok, stream_id()} | {error, term()}.
request(Conn, Headers) ->
    quic_h3_connection:request(Conn, Headers).

%% @doc Send an HTTP request with options.
%%
%% Options:
%% <ul>
%%   <li>`end_stream' - Close the request side after the headers
%%       (default `true').</li>
%%   <li>`flow_control' - `auto' (default) or `manual'. With `manual' the
%%       response body waits for {@link consume/3}: the server can send at
%%       most one stream window past what the caller consumed.</li>
%%   <li>`early_data' - On a resumed connection, a request made before
%%       the handshake completes is sent as 0-RTT when its method is
%%       GET, HEAD, OPTIONS or TRACE. Any other method waits for the
%%       handshake, since 0-RTT data can be replayed (RFC 8470 Section
%%       4). `true' sends it as 0-RTT anyway (default `false').</li>
%% </ul>
%% @end
-spec request(conn(), headers(), map()) -> {ok, stream_id()} | {error, term()}.
request(Conn, Headers, Opts) ->
    quic_h3_connection:request(Conn, Headers, Opts).

%% @doc Open a client-initiated bidirectional stream outside the H3
%% request/response flow. Equivalent to `open_bidi_stream(Conn, undefined)'
%% — the stream is a plain request stream and the caller is responsible
%% for HEADERS/DATA framing (typically not useful on its own; prefer the
%% `/2' form below).
%% @end
-spec open_bidi_stream(conn()) -> {ok, stream_id()} | {error, term()}.
open_bidi_stream(Conn) ->
    quic_h3_connection:open_bidi_stream(Conn, undefined).

%% @doc Open a client-initiated bidirectional stream and pre-claim it
%% with an extension signal type (e.g. WebTransport's `16#41').
%%
%% When `SignalType' is a non-negative integer, the stream is recorded
%% in the H3 connection's claimed-bidi table. Subsequent inbound data
%% on that stream bypasses the HTTP/3 request parser and is delivered
%% to the connection owner as
%% `{quic_h3, Conn, {stream_type_data, bidi, StreamId, Data, Fin}}'.
%% The owner also receives
%% `{quic_h3, Conn, {stream_type_open, bidi, StreamId, SignalType}}'
%% at open time, mirroring the peer-initiated claimed-bidi path.
%%
%% The caller sends the extension signal varint (and any session/header
%% prefix) itself via `send_data/4' — this API is extension-agnostic.
%%
%% When `SignalType' is `undefined', no claim is recorded and the stream
%% behaves as a normal H3 request stream.
%% @end
-spec open_bidi_stream(conn(), non_neg_integer() | undefined) ->
    {ok, stream_id()} | {error, term()}.
open_bidi_stream(Conn, SignalType) ->
    quic_h3_connection:open_bidi_stream(Conn, SignalType).

%% @doc Open and pre-claim a bidirectional stream, as `open_bidi_stream/2',
%% choosing its receive credit. With `#{flow_control => manual}' the peer
%% may send one stream window past what the owner has consumed with
%% `consume/3', counting payload bytes only. `#{}' or
%% `#{flow_control => auto}' is the same as `open_bidi_stream/2'.
%%
%% ```
%% {ok, StreamId} = quic_h3:open_bidi_stream(Conn, 16#41, #{flow_control => manual}),
%% %% after handling the Data of a stream_type_data event:
%% ok = quic_h3:consume(Conn, StreamId, byte_size(Data)).
%% '''
%% @end
-spec open_bidi_stream(conn(), non_neg_integer(), #{flow_control => auto | manual}) ->
    {ok, stream_id()} | {error, term()}.
open_bidi_stream(Conn, SignalType, Opts) when
    is_integer(SignalType), SignalType >= 0, is_map(Opts)
->
    case maps:get(flow_control, Opts, auto) of
        Flow when Flow =:= auto; Flow =:= manual ->
            quic_h3_connection:open_bidi_stream(Conn, SignalType, Flow);
        _ ->
            {error, badarg}
    end.

%% @doc Open a unidirectional stream of an extension type (e.g.
%% WebTransport's `16#54'), write the stream-type varint and claim it.
%%
%% The owner receives
%% `{quic_h3, Conn, {stream_type_open, uni, StreamId, StreamType}}', and
%% later `{stream_type_stop_sending, uni, StreamId, ErrorCode}' if the peer
%% stops the stream, as for a stream it opened. Write the rest of the
%% stream with `quic:send_data/4' on `get_quic_conn/1'.
%% @end
-spec open_uni_stream(conn(), non_neg_integer()) -> {ok, stream_id()} | {error, term()}.
open_uni_stream(Conn, StreamType) when is_integer(StreamType), StreamType >= 0 ->
    quic_h3_connection:open_uni_stream(Conn, StreamType).

%%====================================================================
%% Shared API (Client and Server)
%%====================================================================

%% @doc Send body data on a request stream.
%%
%% For clients, this sends request body data.
%% For servers, this sends response body data: after a HEAD, 204 or 304
%% response it returns `ok' and sends nothing, and before a final response
%% it returns `{error, no_final_response}'.
%% @end
-spec send_data(conn(), stream_id(), binary()) -> ok | {error, send_queue_full | term()}.
send_data(Conn, StreamId, Data) ->
    quic_h3_connection:send_data(Conn, StreamId, Data).

%% @doc Send body data with fin flag.
%%
%% Set `Fin' to `true' to indicate the end of the body. A server gets `ok'
%% with nothing sent after a HEAD, 204 or 304 response, and
%% `{error, no_final_response}' before a final response.
%%
%% Returns `{error, send_queue_full}' when the connection's send queue is
%% full. Nothing was written; wait for the connection to drain and send
%% the same piece again. Once the queue is below half its ceiling, the
%% caller receives `{quic_h3, Conn, {send_ready, StreamId}}', once.
%% @end
-spec send_data(conn(), stream_id(), binary(), boolean()) ->
    ok | {error, send_queue_full | term()}.
send_data(Conn, StreamId, Data, Fin) ->
    quic_h3_connection:send_data(Conn, StreamId, Data, Fin).

%% @doc Send trailers on a request stream.
%%
%% Trailers are sent after the body and signal the end of the stream. A
%% server gets `ok' with nothing sent after a HEAD, 204 or 304 response, and
%% `{error, no_final_response}' before a final response.
%% @end
-spec send_trailers(conn(), stream_id(), headers()) -> ok | {error, term()}.
send_trailers(Conn, StreamId, Trailers) ->
    quic_h3_connection:send_trailers(Conn, StreamId, Trailers).

%% @doc Cancel a stream with H3_REQUEST_CANCELLED error.
-spec cancel(conn(), stream_id()) -> ok.
cancel(Conn, StreamId) ->
    quic_h3_connection:cancel_stream(Conn, StreamId).

%% @doc Cancel a stream with a specific error code.
-spec cancel(conn(), stream_id(), error_code()) -> ok.
cancel(Conn, StreamId, ErrorCode) ->
    quic_h3_connection:cancel_stream(Conn, StreamId, ErrorCode).

%% @doc Initiate graceful shutdown.
%%
%% Sends a GOAWAY frame to the peer. No new requests will be
%% accepted, but existing streams will complete.
%% @end
-spec goaway(conn()) -> ok.
goaway(Conn) ->
    quic_h3_connection:goaway(Conn).

%% @doc Close the connection.
%%
%% Immediately closes the HTTP/3 connection and underlying QUIC connection.
%% @end
-spec close(conn()) -> ok.
close(Conn) ->
    quic_h3_connection:close(Conn).

%% @doc Close the connection with an HTTP/3 error code.
%%
%% Same as `close/1', but the peer receives `ErrorCode' in CONNECTION_CLOSE,
%% for example `H3_SETTINGS_ERROR' (0x109) or `H3_ID_ERROR' (0x108).
%% @end
-spec close(conn(), error_code()) -> ok.
close(Conn, ErrorCode) when is_integer(ErrorCode), ErrorCode >= 0, ErrorCode < (1 bsl 62) ->
    quic_h3_connection:close(Conn, ErrorCode).

%% @doc Register a handler to receive stream body data.
%%
%% By default, body data messages are sent to the connection owner.
%% For server handlers that need to receive body data (e.g., POST bodies),
%% call this function to redirect data to the handler process.
%%
%% The handler will receive messages of the form:
%% `{quic_h3, Conn, {data, StreamId, Data, Fin}}'
%%
%% If data arrived before registration, it is returned as a list of
%% `{Data, Fin}' tuples that the handler should process.
%%
%% Example:
%% ```
%% handle_request(Conn, StreamId, <<"POST">>, _Path, _Headers) ->
%%     case quic_h3:set_stream_handler(Conn, StreamId, self()) of
%%         ok ->
%%             receive_body(Conn, StreamId, <<>>);
%%         {ok, BufferedChunks} ->
%%             Body = process_chunks(BufferedChunks),
%%             receive_body(Conn, StreamId, Body)
%%     end.
%% '''
%% @end
-spec set_stream_handler(conn(), stream_id(), pid()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, HandlerPid) ->
    quic_h3_connection:set_stream_handler(Conn, StreamId, HandlerPid).

%% @doc Register a handler with options.
%%
%% Options:
%% <ul>
%%   <li>`drain_buffer' - If true (default), returns buffered data.
%%       If false, sends buffered data as messages.</li>
%%   <li>`flow_control' - `auto' (default) grants the peer receive credit
%%       as data arrives. `manual' grants it only for the bytes the
%%       handler returns with {@link consume/3}, so a handler that stops
%%       reading stops the peer after one stream window. Data buffered
%%       before registration counts as received and is consumed like any
%%       other. Without the option the stream keeps its current mode.</li>
%% </ul>
%% @end
-spec set_stream_handler(conn(), stream_id(), pid(), map()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, HandlerPid, Opts) ->
    quic_h3_connection:set_stream_handler(Conn, StreamId, HandlerPid, Opts).

%% @doc Unregister a stream handler.
%%
%% Future data will be sent to the connection owner, which consumes it on a
%% server with `handler => none'. There, what the handler was given
%% counts as consumed, as when it ends, and what the owner was given before
%% is still owed.
%% @end
-spec unset_stream_handler(conn(), stream_id()) -> ok.
unset_stream_handler(Conn, StreamId) ->
    quic_h3_connection:unset_stream_handler(Conn, StreamId).

%% @doc Return receive credit on a `flow_control => manual' stream.
%%
%% Call it after processing `Bytes' of body received on `StreamId'; the
%% peer may then send up to one stream window past what was consumed.
%% HTTP/3 framing is credited without it, so count payload bytes only.
%% On a stream claimed with `{claim, #{flow_control => manual}}' or
%% opened with `open_bidi_stream/3', count the `Data' of its
%% `stream_type_data' events; the stream type is credited without it.
%% On a server with `handler => none' the owner calls it for the
%% request bodies it receives.
%% A no-op returning `ok' on an `auto' stream. Returns
%% `{error, unknown_stream}' once the stream is finished or reset.
%%
%% ```
%% ok = quic_h3:set_stream_handler(Conn, StreamId, self(), #{flow_control => manual}),
%% %% after handling Data:
%% ok = quic_h3:consume(Conn, StreamId, byte_size(Data)).
%% '''
%% @end
-spec consume(conn(), stream_id(), non_neg_integer()) -> ok | {error, term()}.
consume(Conn, StreamId, Bytes) ->
    quic_h3_connection:consume(Conn, StreamId, Bytes).

%%====================================================================
%% Server API
%%====================================================================

%% @doc Start an HTTP/3 server.
%%
%% The server listens on the given port and accepts HTTP/3 connections.
%% Each incoming request triggers the handler with request details.
%%
%% The handler can be:
%% <ul>
%%   <li>A function: `fun(Conn, StreamId, Method, Path, Headers) -> ok'</li>
%%   <li>A module implementing `handle_request/5'</li>
%%   <li>`none': no process is started, and the connection's owner answers
%%       the requests it is told of. It also receives the bodies, in
%%       order with the requests, and returns credit with `consume/3'.
%%       Set the owner with `connection_handler'.</li>
%% </ul>
%%
%% Example:
%% ```
%% {ok, _} = quic_h3:start_server(my_server, 4433, #{
%%%     cert => CertDer,
%%%     key => KeyTerm,
%%%     handler => fun(Conn, StreamId, <<"GET">>, Path, _) ->
%%%         Body = <<"Hello from ", Path/binary>>,
%%%         quic_h3:send_response(Conn, StreamId, 200, []),
%%%         quic_h3:send_data(Conn, StreamId, Body, true)
%%%     end
%%% }).
%%% '''
%%
%% Receiving datagrams / stream-type events: when `h3_datagram_enabled'
%% or `stream_type_handler' is used, owner-addressed messages are
%% emitted per connection. Supply a durable receiver by returning
%% `#{owner => Pid}' from the per-connection `connection_handler'
%% callback. Without an explicit owner those messages route to the
%% listener process, where they are discarded.
%% @end
-spec start_server(Name, Port, Opts) -> {ok, pid()} | {error, term()} when
    Name :: atom(),
    Port :: inet:port_number(),
    Opts :: server_opts().
start_server(Name, Port, Opts) ->
    ListenerDefaults = h3_defaults(Opts),
    PerConn = maps:get(connection_handler, Opts, undefined),
    QuicOpts0 = build_server_quic_opts(Opts),
    QuicOpts = QuicOpts0#{
        connection_handler => fun(ConnPid, _ConnRef) ->
            h3_connection_handler(
                ConnPid, resolve_per_conn_opts(ListenerDefaults, PerConn, ConnPid)
            )
        end
    },
    quic:start_server(Name, Port, QuicOpts).

%% The per-connection H3 options, validated. For a listener they are what
%% every connection starts from.
h3_defaults(Opts) ->
    build_h3_opts(Opts#{
        handler => maps:get(handler, Opts, fun default_handler/5),
        settings => maps:get(settings, Opts, #{})
    }).

%% Merge per-connection overrides (returned by the caller-supplied
%% connection_handler fun) over the listener defaults. Keeps the
%% no-hook behaviour identical to the listener-wide setup.
resolve_per_conn_opts(Defaults, undefined, _ConnPid) ->
    Defaults;
resolve_per_conn_opts(Defaults, Fun, ConnPid) when is_function(Fun, 1) ->
    Overrides = Fun(ConnPid),
    true = is_map(Overrides),
    maps:merge(Defaults, Overrides).

%% @doc Start the server side of HTTP/3 on a QUIC connection the caller
%% already holds, and return the HTTP/3 process.
%%
%% Use it from a listener's `alpn_handler' to serve HTTP/3 beside other
%% protocols on one port (see the module doc). Returning the HTTP/3
%% process from the hook makes it the QUIC connection's owner during the
%% handshake, before any stream event.
%%
%% `Opts' takes the options `start_server/3' applies to each connection:
%% `handler', `settings', `stream_type_handler', `h3_datagram_enabled',
%% `max_buffered_body', `max_owner_queue',
%% `defer_requests_until_settings', `stream_reset_final_size',
%% `notify_streams_available', `qpack_never_indexed',
%% `request_end_stream' and `owner'.
%% `owner' defaults to the caller, which inside `alpn_handler' is the
%% QUIC connection process, so pass the process that should receive the
%% owner events.
%%
%% The handler can be:
%% <ul>
%%   <li>A function: `fun(Conn, StreamId, Method, Path, Headers) -> ok'</li>
%%   <li>A module implementing `handle_request/5'</li>
%%   <li>`none': the owner answers, as for `start_server/3'</li>
%% </ul>
%%
%% Example:
%% ```
%% alpn_handler => fun
%%     (Conn, <<"h3">>) ->
%%         quic_h3:accept(Conn, #{handler => fun my_http:handle/5, owner => Router});
%%     (Conn, <<"myproto">>) ->
%%         {ok, spawn(fun() -> myproto:loop(Conn) end)}
%% end
%% '''
%%
%% Bad options return `{error, {bad_opts, _}}', which fails the
%% handshake. The QUIC options `start_server/3' would set,
%% `stream_reset_final_size', `notify_streams_available',
%% `notify_peer_address' and `max_datagram_frame_size', go on the
%% listener.
%% @end
-spec accept(QuicConn, Opts) -> {ok, pid()} | {error, term()} when
    QuicConn :: pid(),
    Opts :: accept_opts().
accept(QuicConnPid, Opts) ->
    try h3_defaults(Opts) of
        H3Opts -> start_h3_process(QuicConnPid, H3Opts, maps:get(owner, Opts, self()))
    catch
        error:Reason -> {error, Reason}
    end.

%% @doc Stop an HTTP/3 server.
-spec stop_server(atom()) -> ok | {error, term()}.
stop_server(Name) ->
    quic:stop_server(Name).

%% @doc Send an HTTP response (server only).
%%
%% Sends the response status and headers. The body should be
%% sent separately using `send_data/4'. A HEAD, 204 or 304 response is
%% sent at once and ends the stream. A 1xx is interim and can be followed
%% by more. Content-Length is removed from a 1xx and a 204. Status 101
%% returns `{error, status_101_forbidden}'.
%% @end
-spec send_response(conn(), stream_id(), status(), headers()) ->
    ok | {error, term()}.
send_response(Conn, StreamId, Status, Headers) ->
    quic_h3_connection:send_response(Conn, StreamId, Status, Headers).

%% @doc Send a full HTTP response (status, headers and body) in one call.
%%
%% Coalesces the work of `send_response/4' plus a final `send_data/4' with
%% end-stream. HEAD, 204 and 304 responses send no body. A 1xx returns
%% `{error, informational_status}' and 101 `{error, status_101_forbidden}'.
%% @end
-spec respond(conn(), stream_id(), status(), headers(), binary()) ->
    ok | {error, term()}.
respond(Conn, StreamId, Status, Headers, Body) ->
    quic_h3_connection:respond(Conn, StreamId, Status, Headers, Body).

%%====================================================================
%% Server Push API (RFC 9114 Section 4.6)
%%====================================================================

%% @doc Initiate a server push (server only).
%%
%% Sends a PUSH_PROMISE on the request stream and allocates a push ID.
%% Returns the push ID for subsequent send_push_response/send_push_data calls.
%%
%% The Headers should contain the pseudo-headers for the pushed request:
%% `:method', `:scheme', `:authority', and `:path'.
%% @end
-spec push(conn(), stream_id(), headers()) -> {ok, push_id()} | {error, term()}.
push(Conn, RequestStreamId, Headers) ->
    quic_h3_connection:push(Conn, RequestStreamId, Headers).

%% @doc Send response headers on a push stream (server only).
%%
%% After push/3 returns a push ID, use this to send the response headers.
%% The `:status' pseudo-header is added automatically. A pushed response to
%% HEAD, or a 204 or 304, ends the push stream. Status 101 returns
%% `{error, status_101_forbidden}'.
%% @end
-spec send_push_response(conn(), push_id(), status(), headers()) -> ok | {error, term()}.
send_push_response(Conn, PushId, Status, Headers) ->
    quic_h3_connection:send_push_response(Conn, PushId, Status, Headers).

%% @doc Send data on a push stream (server only).
%%
%% Set Fin to true to indicate this is the last data. Returns `ok' and sends
%% nothing after a HEAD, 204 or 304 pushed response, and
%% `{error, no_final_response}' before a final one.
%% @end
-spec send_push_data(conn(), push_id(), binary(), boolean()) -> ok | {error, term()}.
send_push_data(Conn, PushId, Data, Fin) ->
    quic_h3_connection:send_push_data(Conn, PushId, Data, Fin).

%%====================================================================
%% Client Push API
%%====================================================================

%% @doc Set the maximum push ID (client only).
%%
%% This enables server push up to the specified push ID.
%% Call this after connecting to allow the server to push resources.
%% The MaxPushId cannot be decreased once set.
%%
%% Example:
%% ```
%% %% Enable push with up to 10 promised resources (push IDs 0-9)
%% ok = quic_h3:set_max_push_id(Conn, 9).
%% '''
%% @end
-spec set_max_push_id(conn(), push_id()) -> ok | {error, term()}.
set_max_push_id(Conn, MaxPushId) ->
    quic_h3_connection:set_max_push_id(Conn, MaxPushId).

%% @doc Cancel a push (client only).
%%
%% Sends CANCEL_PUSH to tell the server we don't want this push.
%% Can be called after receiving a push_promise notification.
%% @end
-spec cancel_push(conn(), push_id()) -> ok.
cancel_push(Conn, PushId) ->
    quic_h3_connection:cancel_push(Conn, PushId).

%%====================================================================
%% HTTP Datagrams (RFC 9297)
%%====================================================================

%% @doc Send an HTTP Datagram bound to a request stream.
%%
%% Enabled by passing `h3_datagram_enabled => true' to
%% {@link connect/3} or {@link start_server/3}; the underlying QUIC
%% connection must also advertise a non-zero `max_datagram_frame_size'
%% (RFC 9221) for the H3 extension to go live.
%%
%% Returns `{error, h3_datagrams_disabled}' when the extension was not
%% negotiated, `{error, unknown_stream}' when the stream id is not a
%% known request stream, or one of the RFC 9221 error atoms
%% (`datagrams_not_supported', `datagram_too_large',
%% `datagram_too_large_for_path', `congestion_limited') forwarded from
%% the QUIC layer.
%%
%% Payload for a WebTransport-style CONNECT session is typically handed
%% over unmodified; the quarter-stream-id prefix is added automatically.
%% @end
-spec send_datagram(conn(), stream_id(), iodata()) -> ok | {error, term()}.
send_datagram(Conn, StreamId, Data) ->
    quic_h3_connection:send_datagram(Conn, StreamId, Data).

%% @doc Whether both sides negotiated RFC 9297 support and the
%% extension is live on this connection.
-spec h3_datagrams_enabled(conn()) -> boolean().
h3_datagrams_enabled(Conn) ->
    quic_h3_connection:h3_datagrams_enabled(Conn).

%% @doc Largest payload one H3 DATAGRAM for the given stream can carry
%% now: `quic:datagram_max_size/1' less the quarter stream ID. Returns 0
%% if RFC 9297 isn't live or the peer advertised 0 for
%% `max_datagram_frame_size'.
-spec max_datagram_size(conn(), stream_id()) -> non_neg_integer().
max_datagram_size(Conn, StreamId) ->
    quic_h3_connection:max_datagram_size(Conn, StreamId).

%%====================================================================
%% Query API
%%====================================================================

%% @doc Get local HTTP/3 settings.
-spec get_settings(conn()) -> map().
get_settings(Conn) ->
    quic_h3_connection:get_settings(Conn).

%% @doc Get peer HTTP/3 settings.
%%
%% Returns `undefined' if SETTINGS has not been received yet.
%% @end
-spec get_peer_settings(conn()) -> map() | undefined.
get_peer_settings(Conn) ->
    quic_h3_connection:get_peer_settings(Conn).

%% @doc Get the underlying QUIC connection for an H3 connection.
%%
%% Needed for WebTransport which uses native QUIC streams alongside H3.
%% @end
-spec get_quic_conn(conn()) -> pid().
get_quic_conn(Conn) ->
    quic_h3_connection:get_quic_conn(Conn).

%% @doc Report whether the peer accepted 0-RTT early data.
%%
%% Returns `true' if the server accepted 0-RTT, `false' if it rejected
%% the early data, or `unknown' before the handshake reaches a state
%% where the outcome is known. RFC 9001 Section 4.6.
%% @end
-spec early_data_accepted(conn()) -> boolean() | unknown.
early_data_accepted(Conn) ->
    gen_statem:call(Conn, early_data_accepted).

%% @doc Wait for H3 connection to be ready.
%%
%% Blocks until the connection is established and SETTINGS exchanged,
%% until the QUIC connection fails (the failure reason is returned, e.g.
%% `{certificate_invalid, _}'), or until the timeout expires.
%% @end
-spec wait_connected(conn(), timeout()) -> ok | {error, timeout | term()}.
wait_connected(Conn, Timeout) ->
    receive
        {quic_h3, Conn, connected} -> ok;
        {quic_h3, Conn, {closed, Reason}} -> {error, Reason}
    after Timeout ->
        {error, timeout}
    end.

%%====================================================================
%% Internal Functions
%%====================================================================

to_binary(Host) when is_binary(Host) ->
    Host;
to_binary(Host) when is_list(Host) ->
    list_to_binary(Host);
to_binary({A, B, C, D}) when is_integer(A), is_integer(B), is_integer(C), is_integer(D) ->
    list_to_binary(inet:ntoa({A, B, C, D}));
to_binary({A, B, C, D, E, F, G, H}) when
    is_integer(A),
    is_integer(B),
    is_integer(C),
    is_integer(D),
    is_integer(E),
    is_integer(F),
    is_integer(G),
    is_integer(H)
->
    list_to_binary(inet:ntoa({A, B, C, D, E, F, G, H})).

build_client_quic_opts(Host, Opts) ->
    BaseOpts = owner_notices(Opts, #{
        alpn => [<<"h3">>],
        server_name => Host,
        %% Read by quic_h3_connection, the owner, never by the application.
        stream_reset_final_size => true
    }),
    %% Add TLS options
    TlsOpts = maps:with([cert, key, cacerts, cacertfile, verify], Opts),
    %% Add any custom QUIC options
    QuicOpts = maps:get(quic_opts, Opts, #{}),
    Merged = maps:merge(maps:merge(BaseOpts, TlsOpts), QuicOpts),
    maybe_enable_quic_datagrams(Opts, Merged).

-ifdef(TEST).
test_client_quic_opts(Opts) ->
    build_client_quic_opts(<<"example.com">>, Opts).
-endif.

build_server_quic_opts(Opts) ->
    BaseOpts = owner_notices(Opts, #{
        alpn => [<<"h3">>],
        %% Read by quic_h3_connection, the owner, never by the application.
        stream_reset_final_size => true
    }),
    %% TLS options (required for server)
    %% quic:start_server/3 refuses fail_if_no_peer_cert.
    ClientAuth = [verify, require_client_cert, fail_if_no_peer_cert],
    TlsOpts = maps:with([cert, key, cacerts, cacertfile | ClientAuth], Opts),
    %% Custom QUIC options
    QuicOpts = maps:get(quic_opts, Opts, #{}),
    Merged = maps:merge(maps:merge(BaseOpts, TlsOpts), QuicOpts),
    maybe_enable_quic_datagrams(Opts, Merged).

%% When the caller opts into H3 datagrams but hasn't explicitly set
%% max_datagram_frame_size, default it to 65535 so the QUIC layer
%% advertises support. An explicit caller value is respected.
maybe_enable_quic_datagrams(Opts, QuicOpts) ->
    case maps:get(h3_datagram_enabled, Opts, false) of
        true ->
            case maps:is_key(max_datagram_frame_size, QuicOpts) of
                true -> QuicOpts;
                false -> QuicOpts#{max_datagram_frame_size => 65535}
            end;
        false ->
            QuicOpts
    end.

%% @private
%% Connection handler callback for QUIC server.
%% Called when a new QUIC connection is established (before handshake completes).
%% Runs inside the listener gen_server process, so `self()' is the listener
%% pid — long-lived and trap_exit'ed, suitable as the default H3 owner.
%% `Opts' carries the per-server configuration: `handler', `settings',
%% `stream_type_handler', `h3_datagram_enabled'. A per-connection
%% `connection_handler' callback may supply `owner => Pid' to route
%% extension events (datagrams, stream-type) to a durable receiver.
h3_connection_handler(QuicConnPid, #{handler := Handler, settings := Settings} = Opts) ->
    try build_h3_opts(Opts#{handler => Handler, settings => Settings}) of
        H3Opts -> start_h3_connection(QuicConnPid, H3Opts, maps:get(owner, Opts, self()))
    catch
        error:Reason ->
            %% Declined: the listener stops the connection as well.
            _ = quic:safe_close(QuicConnPid, normal),
            {error, Reason}
    end.

start_h3_connection(QuicConnPid, H3Opts, Owner) ->
    case start_h3_process(QuicConnPid, H3Opts, Owner) of
        {ok, H3Conn} ->
            %% Transfer ownership to H3 process so it receives QUIC events
            %% including the {connected, Info} notification after handshake
            %% completes. A connection already closed is declined.
            case quic_h3_connection:take_over(QuicConnPid, H3Conn) of
                ok -> {ok, H3Conn};
                {error, _} = Error -> Error
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% A request stream gets credit once its reader is known (RFC 9000 Section 4.1).
start_h3_process(QuicConnPid, H3Opts, Owner) ->
    case gen_statem:start_link(quic_h3_connection, {server, QuicConnPid, H3Opts, Owner}, []) of
        {ok, _} = Started ->
            ok = quic_connection:hold_peer_streams(QuicConnPid, Owner),
            Started;
        Error ->
            Error
    end.

%% The per-connection map, validated, with the keys the connection reads.
%% Both callers have set `handler'; an explicit `undefined' is `none'.
build_h3_opts(#{handler := Handler} = Opts) ->
    Base = maps:with(
        [settings, stream_type_handler, h3_datagram_enabled, max_buffered_body], Opts
    ),
    Flags =
        #{
            Name => valid_flag(Name, maps:get(Name, Opts, false))
         || Name <- [
                stream_reset_final_size,
                notify_streams_available,
                qpack_never_indexed,
                defer_requests_until_settings,
                request_end_stream
            ]
        },
    maps:merge(Base, Flags#{
        handler =>
            case Handler of
                undefined -> none;
                _ -> Handler
            end,
        h3_datagram_enabled => maps:get(h3_datagram_enabled, Opts, false),
        max_owner_queue => owner_queue(Opts),
        max_buffered_body => valid_max_buffered_body(
            maps:get(max_buffered_body, Opts, ?H3_MAX_BUFFERED_BODY)
        )
    }).

%% The QUIC option, which also counts for the owner of the HTTP/3 process.
owner_queue(Opts) ->
    Default = maps:get(max_owner_queue, Opts, ?DEFAULT_MAX_OWNER_QUEUE),
    case maps:get(max_owner_queue, maps:get(quic_opts, Opts, #{}), Default) of
        Max when Max =:= infinity; is_integer(Max), Max > 0 -> Max;
        Other -> error({bad_opts, {max_owner_queue, Other}})
    end.

%% A comparison never fails across types in Erlang, so an unvalidated limit
%% would quietly hold everything instead of bounding anything.
valid_max_buffered_body(Bytes) when is_integer(Bytes), Bytes >= 0 ->
    Bytes;
valid_max_buffered_body(Other) ->
    error({bad_opts, {max_buffered_body, Other}}).

%% These options of quic_h3 turn on the QUIC option of the same name,
%% whose messages quic_h3_connection passes on to its owner.
owner_notices(Opts, QuicOpts) ->
    lists:foldl(
        fun(Name, Acc) ->
            case valid_flag(Name, maps:get(Name, Opts, false)) of
                true -> Acc#{Name => true};
                false -> Acc
            end
        end,
        QuicOpts,
        [notify_streams_available, notify_peer_address]
    ).

valid_flag(_Name, Flag) when is_boolean(Flag) ->
    Flag;
valid_flag(Name, Other) ->
    error({bad_opts, {Name, Other}}).

default_handler(Conn, StreamId, _Method, _Path, _Headers) ->
    send_response(Conn, StreamId, 404, [{<<"content-type">>, <<"text/plain">>}]),
    send_data(Conn, StreamId, <<"Not Found">>, true).
