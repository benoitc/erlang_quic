%%% -*- erlang -*-
%%%
%%% QUIC Listener
%%% RFC 9000 Section 5 - Connections
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @doc QUIC server listener for accepting connections.
%%%
%%% This module handles:
%%% - UDP socket management
%%% - Initial packet routing to connections
%%% - Connection ID management
%%% - Stateless retry (optional)
%%%
%%% == Connection Handler Callback ==
%%%
%%% The `connection_handler' option decides which process owns each new
%%% connection, and so which process receives its `{quic, Conn, _}'
%%% events. Use it when you accept connections yourself rather than
%%% through a higher-level server such as `quic_h3'.
%%%
%%% ```
%%% Opts = #{
%%%     cert => Cert,
%%%     key => Key,
%%%     connection_handler => fun(Conn) ->
%%%         %% Return the process that will consume this connection's
%%%         %% events. It becomes the owner before the connection sees
%%%         %% its first packet.
%%%         {ok, HandlerPid}
%%%     end
%%% }
%%% '''
%%%
%%% Return `{ok, HandlerPid}' to take the connection, or `{error, Reason}'
%%% to decline it. The listener then logs it at debug level, stops the
%%% connection before it has seen a packet, and answers the client with
%%% CONNECTION_CLOSE carrying CONNECTION_REFUSED (RFC 9000 Section 5.2.2).
%%% A handler that raises or returns anything else also costs only that
%%% connection: it is logged as an error and the client gets
%%% INTERNAL_ERROR. An arity-2 fun is called as `Fun(Conn, DCID)'.
%%%
%%% === Return the final owner ===
%%%
%%% The listener calls `quic:set_owner_sync/2' on the pid you return and
%%% only then hands the connection its first packet. That is the one
%%% moment at which ownership moves with nothing in flight.
%%%
%%% Do not return a short-lived broker that later transfers ownership to
%%% a worker. Between the broker's last read and the worker's
%%% `set_owner_sync' the connection is still delivering to the broker, and
%%% those events die with it. Draining the broker's mailbox does not close
%%% that window: the connection can emit into it after the drain returns.
%%%
%%% When the owner is an OTP process, take ownership in `init/1', or in
%%% the handler itself before returning:
%%%
%%% ```
%%% connection_handler => fun(Conn) ->
%%%     {ok, Pid} = my_conn:start_link(Conn),
%%%     case quic:set_owner_sync(Conn, Pid) of
%%%         ok ->
%%%             {ok, Pid};
%%%         {error, _} = Error ->
%%%             %% Closed before the swap, `{error, closed}': decline it.
%%%             my_conn:stop(Pid),
%%%             Error
%%%     end
%%% end
%%% '''
%%%
%%% `gen_server' and `gen_statem' both answer `start_link' before running
%%% any post-init callback, so a `set_owner_sync' in `handle_continue' or
%%% in a `state_enter' callback runs once the starter is already back in
%%% control, which reopens the same window.
%%%
%%% === Do not assume `connected' arrives first ===
%%%
%%% A datagram is processed before the connection changes state, so stream
%%% events from that datagram reach the owner ahead of
%%% `{quic, Conn, {connected, Info}}'. A client that coalesces its
%%% Finished with a 1-RTT packet does exactly this. An owner that waits
%%% for `connected' before entering its main loop mis-orders or swallows
%%% whatever came first.
%%%
%%% === Owner death ===
%%%
%%% Accepted connections monitor their owner and stop with
%%% `{shutdown, owner_down}' when it exits, sending CONNECTION_CLOSE to
%%% the peer, the way a `gen_tcp' socket follows its controlling process.
%%% Set `monitor_owner => false' in the listener options to keep a
%%% connection up after its handler dies; it then lives until its idle
%%% timeout, so close it explicitly on the way out.

-module(quic_listener).
-behaviour(gen_server).

%% Suppress pattern warnings for defensive callback handling (user-provided callbacks)
-dialyzer({no_match, [assign_owner/3, apply_filter/3]}).
%% The filter's declared type has no result for it to describe.
-dialyzer({nowarn_function, result_shape/1}).

-export([
    start_link/2,
    start/2,
    stop/1,
    get_port/1,
    get_sockname/1,
    get_connections/1,
    register_cid/3,
    retire_cid/2,
    address_validated/2,
    admitted/2,
    has_auth_method/1,
    validate_reset_secret/1,
    validate_lb_config/1,
    validate_address_validation/1,
    validate_datagram_filter/1
]).

-export_type([datagram_filter/0]).

%% gen_server callbacks
-export([
    init/1,
    handle_continue/2,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2,
    code_change/3,
    format_status/1
]).

-ifdef(TEST).
-compile([export_all, nowarn_export_all]).
-endif.

-export([recv_drops/0]).

-include("quic.hrl").
-include_lib("kernel/include/logger.hrl").

%% How long a stopping listener waits for its connections to close.
-define(CLOSE_CONNECTIONS_MS, 1000).
-define(RETRY_TOKEN_MAX_AGE_MS, 10000).
%% Connections whose client address is not yet validated (RFC 9000
%% Section 8.1) past which a client without a token gets a Retry.
-define(DEFAULT_MAX_UNVALIDATED_CONNECTIONS, 1024).

-define(QUIC_LOG_META, #{
    domain => [erlang_quic, listener], report_cb => fun quic_log:format_report/2
}).

%% Packets drained from the listener mailbox into one receive sweep.
-define(RECV_SWEEP_MAX, 256).

%% Listener mailbox length above which the socket-backend receiver drops
%% datagrams that are not for a known connection, and above which it
%% drops everything.
-define(LISTENER_RECV_QUEUE_MAX, 1024).
-define(LISTENER_RECV_QUEUE_HARD_MAX, 4096).
-define(LISTENER_RECV_QUEUE_CHECK_INTERVAL, 16).

%% How this listener has clients prove their address (RFC 9000 Section
%% 8.1.2).
-record(validation, {
    %% `never' sends a Retry only while the server is busy, `always' for
    %% every Initial without a valid token. A fun(Addr) -> boolean()
    %% decides for each of those.
    policy :: address_validation(),
    token_max_age_ms :: non_neg_integer(),
    %% NEW_TOKEN tokens already used
    used_tokens :: ets:tid()
}).

%% TLS credentials and ALPN handed to every connection this listener
%% starts.
-record(listener_tls, {
    %% Cert + private_key are optional; PSK-only listeners run with
    %% both `undefined' and rely on `psks' / `psk_callback'.
    cert :: binary() | undefined,
    cert_chain :: [binary()],
    private_key :: term() | undefined,
    %% TLS 1.3 external PSK (RFC 9846 §4.3.11). Either may be set
    %% independently; per-handshake selection happens in quic_connection.
    psks :: #{binary() => binary()} | undefined,
    psk_callback :: fun((binary()) -> {ok, binary()} | not_found) | undefined,
    %% Per-SNI cert selection (RFC 6066 §3). Invoked with the ClientHello
    %% server_name; its returned cert/key override the static ones above.
    sni_callback ::
        fun((binary() | undefined) -> {ok, map()} | {error, term()}) | undefined,
    alpn_list :: [binary()]
}).

-record(listener_state, {
    recv_queue_max = ?MAX_CONN_RECV_QUEUE_MSGS :: pos_integer(),
    socket :: gen_udp:socket() | socket:socket(),
    %% Socket state for quic_socket abstraction (for GRO support on Linux)
    socket_state :: quic_socket:socket_state() | undefined,
    %% Which socket backend: gen_udp or socket (OTP 27+ with GRO)
    socket_backend = gen_udp :: gen_udp | socket,
    %% GRO receiver process (when using socket backend)
    gro_receiver :: pid() | undefined,
    %% Shared sender serializing server-connection sendmsg calls
    %% (socket backend only; see quic_socket:start_shared_sender/1).
    send_sender :: pid() | undefined,
    send_gso_counter :: atomics:atomics_ref() | undefined,
    %% For refusals and for stateless resets: slot 1 the window, slot 2 the
    %% count, and for resets slot 3 the credit left from the start
    allowances :: {Refusals :: atomics:atomics_ref(), Resets :: atomics:atomics_ref()},
    port :: inet:port_number(),
    tls :: #listener_tls{},
    %% Connection ID -> Pid mapping
    connections :: ets:tid(),
    %% Pid -> Connection ID, for the connections this listener started,
    %% so an exit deletes by key instead of scanning `connections'
    cid_index :: ets:tid(),
    %% The server's connections whose client address is not yet validated,
    %% and the others, one row each: `connections' has a row per
    %% connection ID. A waiting connection (admitted/2) also has the time
    %% it started.
    counted :: {Unvalidated :: ets:tid(), Validated :: ets:tid()},
    max_unvalidated = ?DEFAULT_MAX_UNVALIDATED_CONNECTIONS :: non_neg_integer() | infinity,
    tickets_table :: ets:tid(),
    %% Whether this listener owns the ETS tables (false in pool mode)
    owns_tables = true :: boolean(),
    %% Stateless reset secret (RFC 9000 Section 10.3). Also serves as
    %% the HMAC key for RFC 9000 §8.1 retry / NEW_TOKEN envelopes so
    %% operators only have to manage one rotating secret.
    reset_secret :: binary(),
    validation :: #validation{},
    %% Connection handler callback: fun(Conn) -> {ok, HandlerPid} where Conn is pid()
    connection_handler ::
        fun((pid()) -> {ok, pid()} | {error, term()})
        | fun((pid(), binary()) -> {ok, pid()} | {error, term()})
        | undefined,
    %% QUIC-LB CID configuration (draft-ietf-quic-load-balancers-22)
    cid_config :: #cid_config{} | undefined,
    %% Expected DCID length for short header packets
    dcid_len = 8 :: pos_integer(),
    %% Sockets bound to the preferred_address endpoints the listening
    %% socket does not already cover (RFC 9000 Section 9.6)
    preferred_sockets = [] :: [gen_udp:socket()],
    %% `datagram_filter' option: sees each datagram before it is routed
    datagram_filter :: datagram_filter() | undefined,
    %% Options
    opts :: map()
}).
-type state() :: #listener_state{}.
-type address_validation() ::
    never | always | fun((quic_address_token:addr()) -> boolean()).

%% A function that sees each datagram before the listener routes it.
%% `Source' is where it came from. `{ok, Datagram}' routes `Datagram'
%% instead, `{ok, Datagram, Source1}' also takes `Source1' as the
%% sender, and `drop' discards it.
-type datagram_filter() ::
    fun(
        (Source :: {inet:ip_address(), inet:port_number()}, Datagram :: binary()) ->
            {ok, binary()}
            | {ok, binary(), {inet:ip_address(), inet:port_number()}}
            | drop
    ).

%%====================================================================
%% API
%%====================================================================

%% @doc Start a QUIC listener on the given port.
%% Options:
%%   - cert: Server certificate (DER binary)
%%   - cert_chain: Certificate chain [binary()]
%%   - key: Private key
%%   - alpn: List of supported ALPN protocols
%%   - active_n: Number of packets before socket goes passive (default 100)
%%   - reuseport: Enable SO_REUSEPORT for multiple listeners (default false)
%%   - connections_table: Shared ETS table for connection tracking (pool mode)
%%   - preferred_ipv4: {IP, Port} for preferred IPv4 address (RFC 9000 Section 9.6)
%%   - preferred_ipv6: {IP, Port} for preferred IPv6 address (RFC 9000 Section 9.6)
%%   - address_validation: `never' (default), `always', or a fun of the
%%     client's {IP, Port} returning whether to send a Retry for an Initial
%%     without a valid token (RFC 9000 Section 8.1.2)
-spec start_link(inet:port_number(), map() | fun(() -> map())) ->
    {ok, pid()} | {error, term()}.
start_link(Port, Opts) ->
    gen_server:start_link(?MODULE, {Port, Opts}, []).

%% @doc Start a QUIC listener (without linking to caller).
-spec start(inet:port_number(), map()) -> {ok, pid()} | {error, term()}.
start(Port, Opts) ->
    gen_server:start(?MODULE, {Port, Opts}, []).

%% @doc Stop the listener.
-spec stop(pid()) -> ok.
stop(Listener) ->
    gen_server:stop(Listener).

%% @doc Get the port the listener is bound to.
-spec get_port(pid()) -> inet:port_number().
get_port(Listener) ->
    gen_server:call(Listener, get_port).

%% @doc Get the address the listener is bound to. Resolves the actual bound
%% address from the socket, so it reflects the real value even when the listener
%% was opened with `inet6', `{ip, Addr}' or `{ifaddr, Addr}'.
-spec get_sockname(pid()) ->
    {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
get_sockname(Listener) ->
    gen_server:call(Listener, get_sockname).

%% @doc Get list of active connections.
-spec get_connections(pid()) -> [pid()].
get_connections(Listener) ->
    gen_server:call(Listener, get_connections).

%% @doc Add a connection ID to the routing table. Called by a connection
%% when it issues a new CID (NEW_CONNECTION_ID) so packets the peer sends
%% to the rotated/migrated CID reach the connection (the routing ETS is
%% owned by the listener).
-spec register_cid(pid(), binary(), pid()) -> ok.
register_cid(Listener, CID, ConnPid) ->
    gen_server:cast(Listener, {register_cid, CID, ConnPid}).

%% @doc Remove a connection ID from the routing table (CID retired).
-spec retire_cid(pid(), binary()) -> ok.
retire_cid(Listener, CID) ->
    gen_server:cast(Listener, {retire_cid, CID}).

%% @doc Called by a connection once it has validated its client's
%% address (RFC 9000 Section 8.1).
-spec address_validated(pid(), pid()) -> ok.
address_validated(Listener, ConnPid) ->
    gen_server:cast(Listener, {address_validated, ConnPid}).

%% @private With the `replace_waiting' option: the connection is one to
%% keep. Until then it is waiting, and at `max_connections' the one that
%% has waited longest gives its place to a new client. Used by quic_dist.
-spec admitted(pid(), pid()) -> ok.
admitted(Listener, ConnPid) ->
    gen_server:cast(Listener, {admitted, ConnPid}).

%%====================================================================
%% gen_server callbacks
%%====================================================================

%% @doc false
-spec init({inet:port_number(), map() | fun(() -> map())}) -> term().
init({Port, Sealed}) when is_function(Sealed, 0) ->
    init({Port, quic_redact:open(Sealed)});
init({Port, Opts}) ->
    process_flag(trap_exit, true),

    %% Check which socket backend to use
    %% socket_backend => socket enables GRO on Linux (OTP 27+)
    %% Default: gen_udp for backwards compatibility
    Backend = maps:get(socket_backend, Opts, gen_udp),

    Checks = [
        quic_cert:check_client_auth(Opts),
        validate_reset_secret(Opts),
        validate_lb_config(Opts),
        validate_address_validation(Opts),
        validate_datagram_filter(Opts)
    ],
    case {[Reason || {error, Reason} <- Checks], Backend} of
        {[Reason | _], _} ->
            {stop, Reason};
        {[], socket} ->
            report_port(init_socket_backend(Port, Opts), Opts);
        {[], gen_udp} ->
            report_port(init_genudp_backend(Port, Opts), Opts)
    end.

%% A pool started on port 0 asks its first listener for the port it got.
%% The listener cannot answer a call until it has found its manager, so it
%% sends the port before its start returns.
report_port({ok, {Socket, SocketState, Backend, _, _}, _} = Init, #{report_port_to := Pid}) ->
    Pid ! {?MODULE, bound_port, self(), get_socket_port(Socket, SocketState, Backend)},
    Init;
report_port(Init, _Opts) ->
    Init.

%% Initialize with OTP socket backend (GRO support on Linux), or with
%% gen_udp where the host does not have it.
init_socket_backend(Port, Opts) ->
    case {preferred_endpoints(Opts), quic_socket:open(Port, Opts)} of
        {[_ | _], {ok, SocketState}} ->
            quic_socket:close(SocketState),
            {stop, preferred_address_requires_gen_udp};
        {[], {ok, SocketState}} ->
            case quic_socket:info(SocketState) of
                #{backend := socket} ->
                    Socket = quic_socket:get_socket(SocketState),
                    {ok, {Socket, SocketState, socket, Opts, []}, {continue, discover_manager}};
                #{backend := gen_udp} ->
                    %% Off Linux, open/2 gives a gen_udp socket, which has
                    %% its own receive path here.
                    ?LOG_WARNING(
                        #{what => socket_backend_unavailable, using => gen_udp}, ?QUIC_LOG_META
                    ),
                    quic_socket:close(SocketState),
                    init_genudp_backend(Port, Opts)
            end;
        {_, {error, Reason}} ->
            {stop, Reason}
    end.

%% Initialize with gen_udp backend (default, backwards compatible)
init_genudp_backend(Port, Opts) ->
    ActiveN = maps:get(active_n, Opts, 100),
    ReusePort = maps:get(reuseport, Opts, false),
    ExtraFlags = maps:get(extra_socket_opts, Opts, []),
    Family = extra_socket_family(ExtraFlags),

    %% UDP buffer sizing - larger buffers improve throughput significantly
    %% OS may cap to lower values (check sysctl net.core.rmem_max on Linux)
    RecBuf = maps:get(recbuf, Opts, ?DEFAULT_UDP_RECBUF),
    SndBuf = maps:get(sndbuf, Opts, ?DEFAULT_UDP_SNDBUF),

    SocketOpts =
        [
            binary,
            Family,
            {active, ActiveN},
            {reuseaddr, quic_socket:reuseaddr_for_port(Port)},
            {recbuf, RecBuf},
            {sndbuf, SndBuf}
        ] ++
            case ReusePort of
                true -> [{reuseport, true}, {reuseport_lb, true}];
                false -> []
            end ++ quic_socket:dont_fragment_opts(Family) ++ ExtraFlags,
    case gen_udp:open(Port, SocketOpts) of
        {ok, Socket} ->
            case open_preferred_sockets(Socket, Opts) of
                {ok, Preferred} ->
                    {ok, {Socket, undefined, gen_udp, Opts, Preferred},
                        {continue, discover_manager}};
                {error, Reason} ->
                    gen_udp:close(Socket),
                    {stop, Reason}
            end;
        {error, Reason} ->
            {stop, Reason}
    end.

preferred_endpoints(Opts) ->
    [E || Key <- [preferred_ipv4, preferred_ipv6], {_, _} = E <- [maps:get(Key, Opts, undefined)]].

%% A client that moves to the preferred address sends there, so something
%% has to receive it: the listening socket when it is bound to that
%% endpoint or to the wildcard of its family on the same port, a socket of
%% its own otherwise.
open_preferred_sockets(Socket, Opts) ->
    {ok, Bound} = inet:sockname(Socket),
    open_preferred_sockets(
        [E || E <- preferred_endpoints(Opts), not covers(Bound, E)], Opts, []
    ).

open_preferred_sockets([], _Opts, Acc) ->
    {ok, lists:reverse(Acc)};
open_preferred_sockets([{IP, Port} = Endpoint | Rest], Opts, Acc) ->
    SocketOpts = [
        binary,
        address_family(IP),
        {ip, IP},
        {active, maps:get(active_n, Opts, 100)},
        {recbuf, maps:get(recbuf, Opts, ?DEFAULT_UDP_RECBUF)},
        {sndbuf, maps:get(sndbuf, Opts, ?DEFAULT_UDP_SNDBUF)}
        | case maps:get(reuseport, Opts, false) of
            true -> [{reuseport, true}, {reuseport_lb, true}];
            false -> []
        end ++ quic_socket:dont_fragment_opts(address_family(IP))
    ],
    case gen_udp:open(Port, SocketOpts) of
        {ok, S} ->
            open_preferred_sockets(Rest, Opts, [S | Acc]);
        {error, Reason} ->
            lists:foreach(fun gen_udp:close/1, Acc),
            {error, {preferred_address, Endpoint, Reason}}
    end.

covers({IP, Port}, {IP, Port}) -> true;
covers({{0, 0, 0, 0}, Port}, {{_, _, _, _}, Port}) -> true;
covers({{0, 0, 0, 0, 0, 0, 0, 0}, Port}, {{_, _, _, _, _, _, _, _}, Port}) -> true;
covers(_Bound, _Endpoint) -> false.

address_family({_, _, _, _}) -> inet;
address_family({_, _, _, _, _, _, _, _}) -> inet6.

%% Infer the UDP address family from caller socket options: inet6 when an
%% `inet6' atom or an 8-tuple `{ip, _}' is present, inet otherwise.
extra_socket_family(Extra) ->
    case lists:member(inet6, Extra) of
        true ->
            inet6;
        false ->
            case proplists:get_value(ip, Extra) of
                {_, _, _, _, _, _, _, _} -> inet6;
                _ -> inet
            end
    end.

%% @doc false
handle_continue(discover_manager, {Socket, SocketState, Backend, Opts, Preferred}) ->
    %% Auth-method options: cert+key for X.509 auth, or PSK config
    %% (psks / psk_callback) for TLS 1.3 external PSK (RFC 9846 §4.3.11).
    %% At least one must be provided; both may coexist (per-handshake
    %% selection happens in quic_connection on ClientHello).
    Cert = maps:get(cert, Opts, undefined),
    PrivateKey = maps:get(key, Opts, undefined),
    Psks = maps:get(psks, Opts, undefined),
    PskCallback = maps:get(psk_callback, Opts, undefined),
    SniCallback = maps:get(sni_callback, Opts, undefined),
    case has_auth_method(Opts) of
        ok -> ok;
        {error, no_auth_method} -> exit({listener_init_failed, no_auth_method})
    end,
    CertChain = maps:get(cert_chain, Opts, []),
    ALPNList = maps:get(alpn, Opts, [<<"h3">>]),
    ConnHandler = maps:get(connection_handler, Opts, undefined),

    {ConnTab, TicketTab, Counted, UsedTokens, IndexOpts, OwnsTables} = get_tables(Opts),

    %% Get actual port and bound address
    ActualPort = get_socket_port(Socket, SocketState, Backend),

    %% Generate or use provided stateless reset secret
    ResetSecret = maps:get(reset_secret, Opts, crypto:strong_rand_bytes(32)),

    %% Initialize QUIC-LB CID configuration (draft-ietf-quic-load-balancers-22)
    {ok, {CIDConfig, DCIDLen}} = init_cid_config(Opts, ResetSecret),

    %% Start GRO receiver if using socket backend
    DatagramFilter = maps:get(datagram_filter, Opts, undefined),
    GROReceiver = maybe_start_gro_receiver(
        Backend, SocketState, ConnTab, DCIDLen, DatagramFilter
    ),
    {SendSender, SendGSOCounter} = maybe_start_shared_sender(Backend, SocketState),

    State = #listener_state{
        socket = Socket,
        socket_state = SocketState,
        socket_backend = Backend,
        gro_receiver = GROReceiver,
        send_sender = SendSender,
        send_gso_counter = SendGSOCounter,
        allowances = {new_refusal_allowance(), new_reset_allowance()},
        port = ActualPort,
        tls = #listener_tls{
            cert = Cert,
            cert_chain = CertChain,
            private_key = PrivateKey,
            psks = Psks,
            psk_callback = PskCallback,
            sni_callback = SniCallback,
            alpn_list = ALPNList
        },
        connections = ConnTab,
        cid_index = ets:new(quic_cid_index, [bag, private | IndexOpts]),
        counted = Counted,
        max_unvalidated = maps:get(
            max_unvalidated_connections, Opts, ?DEFAULT_MAX_UNVALIDATED_CONNECTIONS
        ),
        tickets_table = TicketTab,
        owns_tables = OwnsTables,
        reset_secret = ResetSecret,
        validation = #validation{
            policy = guard_decision(maps:get(address_validation, Opts, never)),
            token_max_age_ms = maps:get(address_token_max_age_ms, Opts, 600000),
            used_tokens = UsedTokens
        },
        connection_handler = ConnHandler,
        cid_config = CIDConfig,
        dcid_len = DCIDLen,
        recv_queue_max = quic_socket:recv_queue_max(
            maps:get(max_data, Opts, ?DEFAULT_INITIAL_MAX_DATA)
        ),
        preferred_sockets = Preferred,
        datagram_filter = DatagramFilter,
        opts = Opts
    },
    {noreply, State}.

%% @private
%% Validate that listener options carry at least one viable auth
%% method. Callers check this before starting a listener so the
%% failure surfaces as an error return rather than a supervisor crash.
%% @doc Reset tokens are an HMAC-SHA256 keyed with `reset_secret', which
%% takes 32 bytes or more.
-spec validate_reset_secret(map()) -> ok | {error, {invalid_reset_secret, term()}}.
validate_reset_secret(Opts) ->
    case maps:find(reset_secret, Opts) of
        error -> ok;
        {ok, S} when is_binary(S), byte_size(S) >= 32 -> ok;
        {ok, S} when is_binary(S) -> {error, {invalid_reset_secret, byte_size(S)}};
        {ok, S} -> {error, {invalid_reset_secret, S}}
    end.

%% @doc A listener issues only CIDs its `lb_config' describes, so an
%% `lb_config' that cannot be used is refused instead of ignored.
-spec validate_lb_config(map()) -> ok | {error, {invalid_lb_config, term()}}.
validate_lb_config(Opts) ->
    case init_cid_config(Opts, undefined) of
        {ok, _} -> ok;
        {error, Reason} -> {error, {invalid_lb_config, Reason}}
    end.

%% @doc `address_validation' is `never', `always', or a fun of one
%% argument that decides per Initial.
-spec validate_address_validation(map()) -> ok | {error, {bad_address_validation, term()}}.
validate_address_validation(Opts) ->
    case maps:get(address_validation, Opts, never) of
        never -> ok;
        always -> ok;
        Fun when is_function(Fun, 1) -> ok;
        Other -> {error, {bad_address_validation, Other}}
    end.

%% @doc `datagram_filter' is a function of two arguments, or unset.
-spec validate_datagram_filter(map()) -> ok | {error, {invalid_datagram_filter, term()}}.
validate_datagram_filter(Opts) ->
    case maps:find(datagram_filter, Opts) of
        error -> ok;
        {ok, undefined} -> ok;
        {ok, F} when is_function(F, 2) -> ok;
        {ok, F} -> {error, {invalid_datagram_filter, F}}
    end.

-spec has_auth_method(map()) -> ok | {error, no_auth_method}.
has_auth_method(Opts) when is_map(Opts) ->
    has_auth_method(
        maps:get(cert, Opts, undefined),
        maps:get(key, Opts, undefined),
        maps:get(psks, Opts, undefined),
        maps:get(psk_callback, Opts, undefined),
        maps:get(sni_callback, Opts, undefined)
    ).

%% @private
%% Either a cert+key pair for X.509 auth or PSK config for TLS 1.3
%% external PSK (RFC 9846 §4.3.11) must be present. Both may coexist.
%% A `sni_callback' supplies the cert/key per handshake, so it counts as
%% an auth method even when no static cert/key is configured.
has_auth_method(Cert, Key, _Psks, _Cb, _Sni) when Cert =/= undefined, Key =/= undefined -> ok;
has_auth_method(_Cert, _Key, Psks, _Cb, _Sni) when is_map(Psks), map_size(Psks) > 0 -> ok;
has_auth_method(_Cert, _Key, _Psks, Cb, _Sni) when is_function(Cb, 1) -> ok;
has_auth_method(_Cert, _Key, _Psks, _Cb, Sni) when is_function(Sni, 1) -> ok;
has_auth_method(_, _, _, _, _) -> {error, no_auth_method}.

%% Get socket port depending on backend
get_socket_port(_Socket, SocketState, socket) when SocketState =/= undefined ->
    case quic_socket:sockname(SocketState) of
        {ok, {_IP, Port}} -> Port;
        {error, _} -> 0
    end;
get_socket_port(Socket, _SocketState, gen_udp) ->
    case inet:sockname(Socket) of
        {ok, {_IP, Port}} -> Port;
        {error, _} -> 0
    end.

%% Get the bound {IP, Port} depending on backend.
get_socket_sockname(_Socket, SocketState, socket) when SocketState =/= undefined ->
    quic_socket:sockname(SocketState);
get_socket_sockname(Socket, _SocketState, gen_udp) ->
    inet:sockname(Socket).

%% Start GRO receiver process for socket backend
%%
%% Under load the receiver keeps only the datagrams for a known connection
%% (see forward_to_listener/8). A `datagram_filter' may change a datagram
%% before it is routed, so the receiver cannot tell which are for a known
%% connection and passes `undefined' for the routing table: it then drops
%% only past the hard bound.
maybe_start_gro_receiver(socket, SocketState, Conns, DCIDLen, Filter) when
    SocketState =/= undefined
->
    Listener = self(),
    RouteTab =
        case Filter of
            undefined -> Conns;
            _ -> undefined
        end,
    spawn_link(fun() ->
        gro_receive_loop(
            SocketState, Listener, RouteTab, DCIDLen, ?LISTENER_RECV_QUEUE_CHECK_INTERVAL
        )
    end);
maybe_start_gro_receiver(_, _, _, _, _) ->
    undefined.

maybe_start_shared_sender(socket, SocketState) when SocketState =/= undefined ->
    quic_socket:start_shared_sender(SocketState);
maybe_start_shared_sender(_, _) ->
    {undefined, undefined}.

%% GRO receiver loop - runs in separate process
%% Does blocking recvmsg calls and forwards packets to listener
gro_receive_loop(SocketState, Listener, Conns, DCIDLen, Unchecked) ->
    case quic_socket:recv_from(SocketState, infinity) of
        {ok, {IP, Port}, Source, Packets} ->
            Unchecked1 = forward_to_listener(
                Listener, IP, Port, Source, Packets, Conns, DCIDLen, Unchecked
            ),
            gro_receive_loop(SocketState, Listener, Conns, DCIDLen, Unchecked1);
        {error, closed} ->
            ok;
        {error, _Reason} ->
            %% Retry on transient errors
            gro_receive_loop(SocketState, Listener, Conns, DCIDLen, Unchecked)
    end.

%% The socket backend has no `{active, N}' to leave datagrams in the
%% kernel while the listener is behind. The listener's mailbox is read
%% once per ?LISTENER_RECV_QUEUE_CHECK_INTERVAL forwarded messages, and
%% on every message while it is over the bound.
forward_to_listener(Listener, IP, Port, Source, Packets, _Conns, _DCIDLen, Unchecked) when
    Unchecked < ?LISTENER_RECV_QUEUE_CHECK_INTERVAL
->
    Listener ! {gro_packets, IP, Port, Source, Packets},
    Unchecked + 1;
forward_to_listener(Listener, IP, Port, Source, Packets, Conns, DCIDLen, Unchecked) ->
    case erlang:process_info(Listener, message_queue_len) of
        {message_queue_len, QLen} when QLen > ?LISTENER_RECV_QUEUE_HARD_MAX ->
            count_recv_drop(length(Packets)),
            Unchecked;
        {message_queue_len, QLen} when QLen > ?LISTENER_RECV_QUEUE_MAX ->
            Routable = [P || P <- Packets, routable(P, Conns, DCIDLen)],
            case Routable of
                [] -> ok;
                _ -> Listener ! {gro_packets, IP, Port, Source, Routable}
            end,
            count_recv_drop(length(Packets) - length(Routable)),
            Unchecked;
        _ ->
            Listener ! {gro_packets, IP, Port, Source, Packets},
            0
    end.

routable(_Packet, undefined, _DCIDLen) ->
    true;
routable(Packet, Conns, DCIDLen) ->
    case parse_packet_header(Packet, DCIDLen) of
        {initial, DCID, _SCID, _Version, _Rest} -> ets:member(Conns, DCID);
        {short, DCID, _Rest} -> ets:member(Conns, DCID);
        {long, DCID, _SCID, _PacketType, _Rest} -> ets:member(Conns, DCID);
        _ -> false
    end.

%% @doc false
-spec handle_call(term(), gen_server:from(), state()) -> {reply, term(), state()}.
handle_call(get_port, _From, #listener_state{port = Port} = State) ->
    {reply, Port, State};
%% @doc false
handle_call(
    get_sockname,
    _From,
    #listener_state{
        socket = Socket, socket_state = SocketState, socket_backend = Backend
    } = State
) ->
    {reply, get_socket_sockname(Socket, SocketState, Backend), State};
%% @doc false
handle_call(get_socket_info, _From, #listener_state{socket = Socket, port = Port} = State) ->
    SockInfo = inet:info(Socket),
    {reply, #{port => Port, socket => Socket, info => SockInfo}, State};
handle_call(get_connections, _From, #listener_state{connections = Conns} = State) ->
    Pids = ets:foldl(fun({_CID, Pid}, Acc) -> [Pid | Acc] end, [], Conns),
    {reply, lists:usort(Pids), State};
handle_call(_Request, _From, State) ->
    {reply, {error, unknown_call}, State}.

%% @doc false
-spec handle_cast(term(), state()) -> {noreply, state()}.
handle_cast({register_cid, CID, ConnPid}, State) ->
    add_cid(CID, ConnPid, State),
    {noreply, State};
handle_cast({retire_cid, CID}, #listener_state{connections = Conns, cid_index = Index} = State) ->
    case ets:take(Conns, CID) of
        [{CID, ConnPid}] -> ets:delete_object(Index, {ConnPid, CID});
        [] -> ok
    end,
    {noreply, State};
handle_cast(
    {address_validated, ConnPid},
    #listener_state{counted = {Unvalidated, ValidatedTab}} = State
) ->
    ets:insert(ValidatedTab, ets:take(Unvalidated, ConnPid)),
    {noreply, State};
handle_cast({admitted, ConnPid}, #listener_state{counted = {Unvalidated, ValidatedTab}} = State) ->
    [ets:insert(Tab, {ConnPid}) || Tab <- [Unvalidated, ValidatedTab], ets:member(Tab, ConnPid)],
    {noreply, State};
handle_cast(_Msg, State) ->
    {noreply, State}.

%% @doc false
%% Handle incoming UDP packets (gen_udp backend)
handle_info(
    {udp, Socket, SrcIP, SrcPort, Packet},
    #listener_state{socket = Socket, socket_backend = gen_udp} = State
) ->
    ?LOG_DEBUG(
        #{what => udp_received, src_ip => SrcIP, src_port => SrcPort, size => byte_size(Packet)},
        ?QUIC_LOG_META
    ),
    Items = drain_recv_sweep(Socket, ?RECV_SWEEP_MAX - 1, [{{SrcIP, SrcPort}, [Packet]}]),
    dispatch_recv_sweep(filter_sweep(State#listener_state.datagram_filter, Items), State),
    {noreply, State};
%% Handle GRO packets (socket backend with GRO)
%% May receive multiple packets in single recv call
handle_info(
    {gro_packets, SrcIP, SrcPort, Source, Packets},
    #listener_state{socket_backend = socket} = State
) ->
    ?LOG_DEBUG(
        #{
            what => gro_packets_received,
            src_ip => SrcIP,
            src_port => SrcPort,
            count => length(Packets)
        },
        ?QUIC_LOG_META
    ),
    Items = drain_gro_sweep(
        ?RECV_SWEEP_MAX - length(Packets), [{Source, {{SrcIP, SrcPort}, Packets}}]
    ),
    dispatch_gro_sweep(Items, State),
    {noreply, State};
%% Handle socket going passive (backpressure with {active, N}) - gen_udp only
handle_info(
    {udp_passive, Socket},
    #listener_state{socket = Socket, opts = Opts, socket_backend = gen_udp} = State
) ->
    N = maps:get(active_n, Opts, 100),
    inet:setopts(Socket, [{active, N}]),
    {noreply, State};
handle_info({udp_passive, Socket}, #listener_state{opts = Opts} = State) ->
    case lists:member(Socket, State#listener_state.preferred_sockets) of
        true -> inet:setopts(Socket, [{active, maps:get(active_n, Opts, 100)}]);
        false -> ok
    end,
    {noreply, State};
%% Handle connection process exit
handle_info(
    {'EXIT', Pid, _Reason},
    #listener_state{gro_receiver = GROReceiver, send_sender = SendSender} = State
) ->
    case Pid of
        GROReceiver ->
            %% GRO receiver died - restart it
            NewReceiver = maybe_start_gro_receiver(
                State#listener_state.socket_backend,
                State#listener_state.socket_state,
                State#listener_state.connections,
                State#listener_state.dcid_len,
                State#listener_state.datagram_filter
            ),
            {noreply, State#listener_state{gro_receiver = NewReceiver}};
        SendSender when is_pid(SendSender) ->
            %% Shared sender died: new connections get a fresh one,
            %% existing connections fall back to sending directly.
            {NewSender, NewCounter} = maybe_start_shared_sender(
                State#listener_state.socket_backend,
                State#listener_state.socket_state
            ),
            {noreply, State#listener_state{
                send_sender = NewSender, send_gso_counter = NewCounter
            }};
        _ ->
            cleanup_connection(Pid, State),
            {noreply, State}
    end;
%% A packet to the preferred address. A client only moves there once the
%% handshake is confirmed, so only short headers are routed, and they go
%% out tagged with the socket so the connection answers from it.
handle_info({udp, Socket, SrcIP, SrcPort, Packet}, #listener_state{} = State) ->
    case lists:member(Socket, State#listener_state.preferred_sockets) of
        true -> preferred_datagram(Socket, {SrcIP, SrcPort}, Packet, State);
        false -> ok
    end,
    {noreply, State};
%% Handle UDP from different socket (shouldn't happen)
handle_info({udp, _OtherSocket, _SrcIP, _SrcPort, _Packet}, State) ->
    {noreply, State};
handle_info(_Info, State) ->
    {noreply, State}.

%% Drain the datagram messages already queued in the listener mailbox
%% into one receive sweep, so packets for the same connection arriving
%% as separate messages (distinct flows never GRO-coalesce) are
%% dispatched as one batch: the connection wakes once per sweep instead
%% of once per datagram, and its batched receive path engages even for
%% sparse per-connection traffic. Bounded to keep the listener
%% responsive under floods. Returns [{Addr, Packets}] in arrival order.
drain_recv_sweep(_Socket, Budget, Acc) when Budget =< 0 ->
    lists:reverse(Acc);
drain_recv_sweep(Socket, Budget, Acc) ->
    receive
        {udp, Socket, IP, Port, Packet} ->
            drain_recv_sweep(Socket, Budget - 1, [{{IP, Port}, [Packet]} | Acc])
    after 0 ->
        lists:reverse(Acc)
    end.

%% The same for the socket backend. Each item goes with the local address
%% its packets were sent to.
drain_gro_sweep(Budget, Acc) when Budget =< 0 ->
    lists:reverse(Acc);
drain_gro_sweep(Budget, Acc) ->
    receive
        {gro_packets, IP, Port, Source, Packets} ->
            drain_gro_sweep(Budget - length(Packets), [{Source, {{IP, Port}, Packets}} | Acc])
    after 0 ->
        lists:reverse(Acc)
    end.

%% The `datagram_filter' option: a function the listener calls on each
%% datagram, after GRO splitting and before it looks at the connection ID.
%% It runs in the listener process, so a slow filter holds up every
%% connection of that listener. A filter that raises or returns anything
%% but the three results costs the datagram, not the listener.
%% Unset, the cost is the clause match on `undefined'.
filter_sweep(undefined, Items) ->
    Items;
filter_sweep(Filter, Items) ->
    lists:flatmap(fun({Addr, Packets}) -> filter_datagrams(Filter, Addr, Packets) end, Items).

%% The datagrams of one train after the filter, in order, as runs that
%% share a source address: the filter may give each its own.
filter_datagrams(Filter, Addr, Packets) ->
    filter_datagrams(Filter, Addr, Packets, []).

filter_datagrams(_Filter, _Addr, [], Acc) ->
    lists:reverse([{Addr, lists:reverse(Run)} || {Addr, Run} <- Acc]);
filter_datagrams(Filter, Addr, [Packet | Rest], Acc) ->
    case apply_filter(Filter, Addr, Packet) of
        drop ->
            filter_datagrams(Filter, Addr, Rest, Acc);
        {Addr1, Packet1} ->
            filter_datagrams(Filter, Addr, Rest, add_to_run(Addr1, Packet1, Acc))
    end.

add_to_run(Addr, Packet, [{Addr, Run} | Runs]) -> [{Addr, [Packet | Run]} | Runs];
add_to_run(Addr, Packet, Runs) -> [{Addr, [Packet]} | Runs].

apply_filter(Filter, Addr, Datagram) ->
    try Filter(Addr, Datagram) of
        {ok, Datagram1} when is_binary(Datagram1) ->
            {Addr, Datagram1};
        {ok, Datagram1, {IP, Port} = Addr1} when is_binary(Datagram1) ->
            case valid_source(IP, Port) of
                true -> {Addr1, Datagram1};
                false -> filter_rejected(Addr, bad_source)
            end;
        drop ->
            drop;
        Other ->
            filter_rejected(Addr, result_shape(Other))
    catch
        Class:Reason:Stack ->
            ?LOG_DEBUG(
                #{
                    what => datagram_filter_failed,
                    source => Addr,
                    class => Class,
                    reason => quic_redact:error_tag(Reason),
                    stacktrace => quic_redact:stack(Stack)
                },
                ?QUIC_LOG_META
            ),
            drop
    end.

valid_source(IP, Port) ->
    is_integer(Port) andalso Port > 0 andalso Port =< 65535 andalso inet:is_ip_address(IP).

filter_rejected(Addr, Shape) ->
    ?LOG_DEBUG(
        #{what => datagram_filter_rejected, source => Addr, result => Shape},
        ?QUIC_LOG_META
    ),
    drop.

%% A rejected result is logged by its shape only: it holds the datagram.
result_shape(Result) when is_atom(Result) -> Result;
result_shape(Result) when is_tuple(Result), is_atom(element(1, Result)) -> element(1, Result);
result_shape(_) -> other.

%% A datagram to a preferred address goes through the filter like the rest.
preferred_datagram(Socket, Addr, Packet, #listener_state{datagram_filter = undefined} = State) ->
    route_preferred(Socket, Addr, Packet, State);
preferred_datagram(Socket, Addr, Packet, #listener_state{datagram_filter = Filter} = State) ->
    lists:foreach(
        fun({Addr1, Packets}) ->
            [route_preferred(Socket, Addr1, P, State) || P <- Packets]
        end,
        filter_datagrams(Filter, Addr, [Packet])
    ).

%% Merge the sweep per source address (per-flow packet order preserved,
%% cross-flow order irrelevant) and route each group through the
%% existing batched dispatch, which groups by connection and creates
%% new connections.
dispatch_recv_sweep([{Addr, Packets}], State) ->
    handle_gro_packets(Packets, Addr, State);
dispatch_recv_sweep(Items, State) ->
    maps:foreach(
        fun(Addr, Packets) -> handle_gro_packets(Packets, Addr, State) end,
        group_recv_sweep(Items)
    ).

%% Whatever is sent or started for a packet answers from the address the
%% packet was sent to, so the sweep is dispatched one local address at a
%% time.
dispatch_gro_sweep(Items, #listener_state{socket_state = SS, datagram_filter = Filter} = State) ->
    maps:foreach(
        fun(Source, Sent) ->
            dispatch_recv_sweep(
                filter_sweep(Filter, Sent),
                State#listener_state{socket_state = quic_socket:set_source(SS, Source)}
            )
        end,
        maps:groups_from_list(fun({Source, _}) -> Source end, fun({_, Item}) -> Item end, Items)
    ).

group_recv_sweep(Items) ->
    Grouped = lists:foldl(
        fun({Addr, Packets}, M) ->
            maps:update_with(Addr, fun(L) -> [Packets | L] end, [Packets], M)
        end,
        #{},
        Items
    ),
    maps:map(fun(_, Trains) -> lists:append(lists:reverse(Trains)) end, Grouped).

%% Handle multiple packets received via GRO
%% Groups packets by connection and sends batched messages
handle_gro_packets([], _RemoteAddr, _State) ->
    ok;
handle_gro_packets([Packet], RemoteAddr, State) ->
    %% Single packet - no need to batch
    handle_packet(Packet, RemoteAddr, State);
handle_gro_packets(Packets, RemoteAddr, State) ->
    %% Multiple packets - group by connection ID and batch
    dispatch_batched_packets(Packets, RemoteAddr, State).

%% Group packets by connection ID and dispatch in batches
dispatch_batched_packets(
    Packets,
    RemoteAddr,
    #listener_state{dcid_len = DCIDLen, connections = Conns, recv_queue_max = QueueMax} = State
) ->
    %% Build map of ConnPid -> [Packets] (preserving order)
    Groups = group_packets_by_conn(Packets, DCIDLen, Conns, #{}),
    %% Dispatch each batch
    maps:foreach(
        fun
            ({conn, ConnPid}, PacketList) ->
                %% Reverse to restore original order (we prepended)
                send_packets_to_connection(
                    ConnPid, lists:reverse(PacketList), RemoteAddr, QueueMax
                );
            (unrouted, PacketList) ->
                lists:foreach(
                    fun(P) -> handle_packet(P, RemoteAddr, State) end, lists:reverse(PacketList)
                );
            ({new, DCID, Version}, PacketList) ->
                %% Initial packets that need new connections. A client
                %% flight larger than one datagram (a hybrid
                %% x25519mlkem768 ClientHello is chunked across
                %% Initials) arrives as several packets for the same
                %% unknown DCID: the first starts the connection, the
                %% rest have to reach it too or the handshake stalls
                %% until the client retransmits them.
                [FirstPacket | Rest] = lists:reverse(PacketList),
                case create_connection(FirstPacket, DCID, Version, RemoteAddr, State) of
                    {ok, ConnPid} when Rest =/= [] ->
                        send_packets_to_connection(ConnPid, Rest, RemoteAddr, QueueMax);
                    _ ->
                        %% Retry sent, limit reached or start failed:
                        %% the client resends the whole flight.
                        ok
                end
        end,
        Groups
    ).

%% RFC 9000 Section 14.1: a server discards an Initial in a smaller
%% datagram, and Section 5.2.2 sends no Version Negotiation for one.
-define(MIN_INITIAL_DATAGRAM, 1200).

%% Refusals (RFC 9000 Section 5.2.2) each listener sends per second.
-define(MAX_REFUSALS_PER_SECOND, 100).

%% Stateless resets each listener sends per window (RFC 9000 Section
%% 10.3.3). The peers of a restarted server all send at once and then
%% back off, so a new listener has a credit beyond that, spent once.
-define(MAX_RESETS_PER_WINDOW, 500).
-define(RESET_WINDOW_MS, 100).
-define(RESET_START_CREDIT, 32768).

%% Group packets by their destination connection
group_packets_by_conn([], _DCIDLen, _Conns, Acc) ->
    Acc;
group_packets_by_conn([Packet | Rest], DCIDLen, Conns, Acc) ->
    case parse_packet_header(Packet, DCIDLen) of
        {initial, _DCID, _SCID, _Version, _Rest} when byte_size(Packet) < ?MIN_INITIAL_DATAGRAM ->
            group_packets_by_conn(Rest, DCIDLen, Conns, Acc);
        {initial, DCID, _SCID, Version, _Rest} ->
            case ets:lookup(Conns, DCID) of
                [{DCID, ConnPid}] ->
                    %% Existing connection
                    Key = {conn, ConnPid},
                    Acc1 = maps:update_with(Key, fun(L) -> [Packet | L] end, [Packet], Acc),
                    group_packets_by_conn(Rest, DCIDLen, Conns, Acc1);
                [] ->
                    %% New connection - group by DCID. An unsupported
                    %% version is answered like a lone datagram.
                    Key =
                        case supported_version(Version) of
                            true -> {new, DCID, Version};
                            false -> unrouted
                        end,
                    Acc1 = maps:update_with(Key, fun(L) -> [Packet | L] end, [Packet], Acc),
                    group_packets_by_conn(Rest, DCIDLen, Conns, Acc1)
            end;
        {short, DCID, _Rest} ->
            case ets:lookup(Conns, DCID) of
                [{DCID, ConnPid}] ->
                    {Run, Rest1} = take_dcid_run(Rest, DCID, DCIDLen, [Packet]),
                    Key = {conn, ConnPid},
                    Acc1 = maps:update_with(Key, fun(L) -> Run ++ L end, Run, Acc),
                    group_packets_by_conn(Rest1, DCIDLen, Conns, Acc1);
                [] ->
                    %% Unknown: a lone datagram's handling, stateless reset included
                    Acc1 = maps:update_with(unrouted, fun(L) -> [Packet | L] end, [Packet], Acc),
                    group_packets_by_conn(Rest, DCIDLen, Conns, Acc1)
            end;
        {long, DCID, _SCID, _PacketType, _Rest} ->
            case ets:lookup(Conns, DCID) of
                [{DCID, ConnPid}] ->
                    Key = {conn, ConnPid},
                    Acc1 = maps:update_with(Key, fun(L) -> [Packet | L] end, [Packet], Acc),
                    group_packets_by_conn(Rest, DCIDLen, Conns, Acc1);
                [] ->
                    %% Unknown long header - skip
                    group_packets_by_conn(Rest, DCIDLen, Conns, Acc)
            end;
        {unsupported_version, _DCID, _SCID, _Version} ->
            Acc1 = maps:update_with(unrouted, fun(L) -> [Packet | L] end, [Packet], Acc),
            group_packets_by_conn(Rest, DCIDLen, Conns, Acc1);
        {error, _Reason} ->
            %% Skip invalid packets
            group_packets_by_conn(Rest, DCIDLen, Conns, Acc)
    end.

%% The short-header packets for DCID at the head of the list, newest
%% first, on top of Acc: a train is mostly one connection's packets in a
%% row, and they need no lookup of their own.
take_dcid_run([Packet | Rest] = Packets, DCID, DCIDLen, Acc) ->
    case Packet of
        <<0:1, _:7, DCID:DCIDLen/binary, _/binary>> ->
            take_dcid_run(Rest, DCID, DCIDLen, [Packet | Acc]);
        _ ->
            {Acc, Packets}
    end;
take_dcid_run([], _DCID, _DCIDLen, Acc) ->
    {Acc, []}.

%% Send batched packets to a connection. Tail-drops when the
%% connection's mailbox is over QueueMax, see
%% quic_socket:recv_queue_max/1.
send_packets_to_connection(ConnPid, Packets, RemoteAddr, QueueMax) ->
    case admit(ConnPid, QueueMax) of
        all ->
            forward_packet_chunks(ConnPid, Packets, RemoteAddr);
        one ->
            %% Over the bound: keep one packet of the train so the peer
            %% still gets a timely (dup-)ACK carrying the loss signal,
            %% drop the rest - per-packet-ish drops beat losing whole
            %% GRO trains, which fragments ACK ranges and provokes
            %% retransmit storms.
            count_recv_drop(length(Packets) - 1),
            ConnPid ! {quic_packet, hd(Packets), RemoteAddr},
            ok;
        none ->
            count_recv_drop(length(Packets))
    end.

%% How much of a train a connection with this mailbox takes: all of it
%% up to QueueMax, one packet up to twice that, none above.
admit(ConnPid, QueueMax) ->
    case erlang:process_info(ConnPid, message_queue_len) of
        {message_queue_len, QLen} when QLen > 2 * QueueMax -> none;
        {message_queue_len, QLen} when QLen > QueueMax -> one;
        _ -> all
    end.

%% Forward a train in =< ?MAX_PACKETS_PER_CONN_MSG chunks so the
%% mailbox bound above translates to a bounded packet backlog.
forward_packet_chunks(ConnPid, [Packet], RemoteAddr) ->
    ConnPid ! {quic_packet, Packet, RemoteAddr},
    ok;
forward_packet_chunks(ConnPid, Packets, RemoteAddr) ->
    case length(Packets) =< ?MAX_PACKETS_PER_CONN_MSG of
        true ->
            ConnPid ! {quic_packets, Packets, RemoteAddr},
            ok;
        false ->
            {Chunk, Rest} = lists:split(?MAX_PACKETS_PER_CONN_MSG, Packets),
            ConnPid ! {quic_packets, Chunk, RemoteAddr},
            forward_packet_chunks(ConnPid, Rest, RemoteAddr)
    end.

%% Bench diagnostic: global tail-drop counter, readable via
%% quic_listener:recv_drops/0.
count_recv_drop(N) ->
    Ref =
        case persistent_term:get({?MODULE, recv_drops}, undefined) of
            undefined ->
                R = atomics:new(1, []),
                persistent_term:put({?MODULE, recv_drops}, R),
                R;
            R ->
                R
        end,
    atomics:add(Ref, 1, N).

-spec recv_drops() -> non_neg_integer().
recv_drops() ->
    case persistent_term:get({?MODULE, recv_drops}, undefined) of
        undefined -> 0;
        Ref -> atomics:get(Ref, 1)
    end.

%% @doc false
terminate(_Reason, #listener_state{
    connections = ConnTab,
    cid_index = Index,
    counted = Counted,
    tickets_table = TicketTab,
    owns_tables = OwnsTables,
    socket_state = SocketState,
    socket_backend = Backend,
    socket = Socket,
    send_sender = SendSender
}) ->
    close_connections(ConnTab),
    drain_shared_sender(SendSender),
    %% Close socket based on backend
    case Backend of
        socket when SocketState =/= undefined ->
            quic_socket:close(SocketState);
        _ ->
            safe_close_socket(Socket)
    end,
    %% Only delete ETS tables if we own them (standalone mode, not pool mode)
    case OwnsTables of
        true ->
            safe_delete_table(ConnTab),
            safe_delete_table(TicketTab);
        false ->
            quic_listener_manager:delete_routes(Index, ConnTab, Counted)
    end,
    ok;
terminate(_Reason, _) ->
    %% Handle case where state is not fully initialized (e.g., init failed early)
    ok.

%% @doc false
code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

%% Crash reports and sys:get_status/1 show no key, secret or PSK.
-spec format_status(gen_server:format_status()) -> gen_server:format_status().
format_status(Status) ->
    quic_redact:status(maps:map(fun redact_status_state/2, Status), [state, message, log]).

redact_status_state(state, #listener_state{tls = Tls} = State) ->
    Redacted = quic_redact:fields(Tls, [
        #listener_tls.private_key,
        #listener_tls.psks,
        #listener_tls.psk_callback,
        #listener_tls.sni_callback
    ]),
    quic_redact:fields(State#listener_state{tls = Redacted}, [#listener_state.reset_secret]);
redact_status_state(_Key, Value) ->
    Value.

%%====================================================================
%% Internal Functions
%%====================================================================

%% Stop the connections this listener started, and wait for them, while
%% the socket is still open: each sends CONNECTION_CLOSE as it terminates.
%% With the socket closed first, their clients heard nothing until their
%% own idle timeout.
close_connections(ConnTab) ->
    {links, Links} = process_info(self(), links),
    Linked = sets:from_list(Links, [{version, 2}]),
    Conns = lists:usort([P || {_CID, P} <- safe_tab_list(ConnTab), sets:is_element(P, Linked)]),
    Refs = [stop_connection(P) || P <- Conns],
    await_down(Refs, erlang:monotonic_time(millisecond) + ?CLOSE_CONNECTIONS_MS).

stop_connection(Pid) ->
    Ref = erlang:monitor(process, Pid),
    exit(Pid, shutdown),
    Ref.

%% The connections' last packets, CONNECTION_CLOSE among them, may still
%% be queued at the shared sender: let it send them before the socket goes.
drain_shared_sender(undefined) ->
    ok;
drain_shared_sender(Sender) ->
    Ref = erlang:monitor(process, Sender),
    Sender ! stop,
    await_down([Ref], erlang:monotonic_time(millisecond) + ?CLOSE_CONNECTIONS_MS).

await_down([], _Deadline) ->
    ok;
await_down([Ref | Rest], Deadline) ->
    Left = max(0, Deadline - erlang:monotonic_time(millisecond)),
    receive
        {'DOWN', Ref, process, _, _} -> await_down(Rest, Deadline)
    after Left -> ok
    end.

safe_tab_list(Tab) ->
    try
        ets:tab2list(Tab)
    catch
        error:badarg -> []
    end.

safe_close_socket(Socket) ->
    try
        gen_udp:close(Socket)
    catch
        _:_ -> ok
    end.

safe_delete_table(Tab) ->
    try
        ets:delete(Tab)
    catch
        _:_ -> ok
    end.

%% Initialize QUIC-LB CID configuration from options
%% Returns {ok, {CIDConfig | undefined, DCIDLen}} | {error, Reason}
init_cid_config(Opts, ResetSecret) ->
    case maps:get(lb_config, Opts, undefined) of
        undefined ->
            {ok, {undefined, maps:get(cid_len, Opts, 8)}};
        LBConfig when is_map(LBConfig) ->
            case quic_lb:new_config(LBConfig) of
                {ok, LBCfg} -> lb_cid_config(LBCfg, ResetSecret);
                {error, _} = Error -> Error
            end;
        #lb_config{} = LBCfg ->
            lb_cid_config(LBCfg, ResetSecret);
        _ ->
            {error, badarg}
    end.

lb_cid_config(LBCfg, ResetSecret) ->
    case quic_lb:new_cid_config(#{lb_config => LBCfg, reset_secret => ResetSecret}) of
        {ok, #cid_config{cid_len = CIDLen} = CIDConfig} -> {ok, {CIDConfig, CIDLen}};
        {error, _} = Error -> Error
    end.

add_cid(CID, ConnPid, #listener_state{connections = Conns, cid_index = Index}) ->
    ets:insert(Conns, {CID, ConnPid}),
    ets:insert(Index, {ConnPid, CID}).

%% Remove all CIDs associated with this connection
cleanup_connection(Pid, #listener_state{
    connections = Conns,
    cid_index = Index,
    counted = {Unvalidated, ValidatedTab}
}) ->
    ets:delete(Unvalidated, Pid),
    ets:delete(ValidatedTab, Pid),
    lists:foreach(fun({_, CID}) -> ets:delete_object(Conns, {CID, Pid}) end, ets:take(Index, Pid)).

%% Use provided ETS table or create new one for connection tracking
%% When using pool mode, the supervisor is in the options, query it for the
%% table manager and get the table from it.
%% Returns {ConnTab, TicketTab, {Unvalidated, Validated}, UsedTokens,
%% IndexOpts, OwnsTable} where OwnsTable indicates if this listener should
%% delete the tables on terminate. In pool mode the listeners share the
%% connection counts, so the limits hold for the whole server, and the used
%% tokens, as any of them may get the next Initial with a token.
%% In pool mode the manager inherits the listener's CID index, so it can
%% remove the listener's routes when the listener is killed.
get_tables(#{supervisor := SupPid}) ->
    Children = supervisor:which_children(SupPid),
    {quic_listener_manager, ManagerPid, _, _} = lists:keyfind(quic_listener_manager, 1, Children),
    {ok, {ConnTab, TicketTab, Counted, UsedTokens}} = quic_listener_manager:get_tables(ManagerPid),
    % Pool mode - don't own tables
    {ConnTab, TicketTab, Counted, UsedTokens, [quic_listener_manager:cid_index_heir(ManagerPid)],
        false};
get_tables(_) ->
    ConnTab = ets:new(quic_connections, [set, protected]),
    %% Public: the connections store the tickets they issue here.
    TicketTab = ets:new(quic_tickets, [set, public]),
    Unvalidated = ets:new(quic_unvalidated, [set, private]),
    Validated = ets:new(quic_validated, [set, private]),
    % Standalone mode - own tables
    UsedTokens = quic_address_token:new_used([private]),
    {ConnTab, TicketTab, {Unvalidated, Validated}, UsedTokens, [], true}.

handle_packet(Packet, RemoteAddr, #listener_state{dcid_len = DCIDLen} = State) ->
    case parse_packet_header(Packet, DCIDLen) of
        {initial, _DCID, _SCID, _Version, _Rest} when byte_size(Packet) < ?MIN_INITIAL_DATAGRAM ->
            ok;
        {initial, DCID, _SCID, Version, _Rest} ->
            %% Per-packet routing trace. Logged at debug: every received packet
            %% hits this path (a short-header packet per 1-RTT datagram), so at
            %% info level a busy listener floods the log and burns CPU.
            ?LOG_DEBUG(
                #{
                    what => initial_packet,
                    remote_addr => RemoteAddr,
                    dcid => DCID,
                    version => Version
                },
                ?QUIC_LOG_META
            ),
            handle_initial_packet(Packet, DCID, Version, RemoteAddr, State);
        {unsupported_version, DCID, SCID, Version} when
            byte_size(Packet) >= ?MIN_INITIAL_DATAGRAM
        ->
            send_version_negotiation(DCID, SCID, Version, RemoteAddr, State);
        {unsupported_version, _DCID, _SCID, _Version} ->
            %% RFC 9000 Section 5.2.2: smaller packets MUST be dropped.
            ok;
        {short, DCID, _Rest} ->
            ?LOG_DEBUG(#{what => short_header_packet, dcid => DCID}, ?QUIC_LOG_META),
            route_to_connection(DCID, Packet, RemoteAddr, State);
        {long, DCID, _SCID, PacketType, _Rest} ->
            ?LOG_DEBUG(
                #{what => long_header_packet, packet_type => PacketType, dcid => DCID},
                ?QUIC_LOG_META
            ),
            route_to_connection(DCID, Packet, RemoteAddr, State);
        {error, Reason} ->
            ?LOG_DEBUG(#{what => packet_parse_failed, reason => Reason}, ?QUIC_LOG_META),
            ok
    end.

%% RFC 9000 Section 6.1: a server that receives a long-header packet with a
%% version it does not support MUST respond with a Version Negotiation packet
%% listing the versions it does support. Without this a peer probing with a
%% reserved version, which is how readiness checks and the QUIC Interop
%% Runner detect a live server, gets silence.
supported_version(?QUIC_VERSION_1) -> true;
supported_version(?QUIC_VERSION_2) -> true;
supported_version(_) -> false.

send_version_negotiation(_DCID, _SCID, 0, _RemoteAddr, _State) ->
    %% Version 0 is itself a Version Negotiation packet; never reply to one
    %% (RFC 9000 Section 6.1), or two servers can trade them forever.
    ok;
send_version_negotiation(DCID, SCID, _Version, {IP, Port}, State) ->
    #listener_state{
        socket = Socket,
        socket_state = SocketState,
        socket_backend = Backend
    } = State,
    %% The connection IDs are swapped: our DCID is what the client used as
    %% its source, so the client can match the reply to its attempt.
    Packet = quic_packet:encode_version_negotiation(
        SCID, DCID, [?QUIC_VERSION_1, ?QUIC_VERSION_2]
    ),
    send_packet(Socket, SocketState, Backend, IP, Port, Packet),
    ok.

%% Parse packet header to extract DCID for routing
%% DCIDLen parameter specifies expected DCID length for short header packets
parse_packet_header(
    <<FirstByte, Version:32, DCIDLenField, DCID:DCIDLenField/binary, SCIDLen, SCID:SCIDLen/binary,
        Rest/binary>>,
    _DCIDLen
) when
    FirstByte band 16#80 =:= 16#80
->
    %% Long header - extract packet type from bits 4-5 of first byte.
    %% The bit patterns are version-specific (RFC 9369 §3.2), so map
    %% through the version before classifying. Under an unsupported
    %% version they mean nothing (RFC 8999 Section 5.1).
    PacketType = (FirstByte bsr 4) band 2#11,
    case supported_version(Version) of
        false ->
            {unsupported_version, DCID, SCID, Version};
        true when DCIDLenField > 20; SCIDLen > 20 ->
            {error, cid_too_long};
        true ->
            case quic_packet:bits_to_type(PacketType, Version) of
                initial -> {initial, DCID, SCID, Version, Rest};
                _ -> {long, DCID, SCID, PacketType, Rest}
            end
    end;
parse_packet_header(<<0:1, _:7, Rest/binary>>, DCIDLen) ->
    %% Short header - use configured DCID length
    case Rest of
        <<DCID:DCIDLen/binary, Remaining/binary>> ->
            {short, DCID, Remaining};
        _ ->
            {error, short_header_too_small}
    end;
parse_packet_header(_, _DCIDLen) ->
    {error, invalid_header}.

%% Handle Initial packet - may create new connection
handle_initial_packet(
    Packet,
    DCID,
    Version,
    RemoteAddr,
    #listener_state{connections = Conns, recv_queue_max = QueueMax} = State
) ->
    case ets:lookup(Conns, DCID) of
        [{DCID, ConnPid}] ->
            %% Existing connection
            send_packets_to_connection(ConnPid, [Packet], RemoteAddr, QueueMax);
        [] ->
            %% New connection
            create_connection(Packet, DCID, Version, RemoteAddr, State)
    end.

%% Route packet to existing connection
route_to_connection(
    DCID,
    Packet,
    RemoteAddr,
    #listener_state{connections = Conns, recv_queue_max = QueueMax} = State
) ->
    case ets:lookup(Conns, DCID) of
        [{DCID, ConnPid}] ->
            send_packets_to_connection(ConnPid, [Packet], RemoteAddr, QueueMax);
        [] ->
            %% Unknown connection - potentially send stateless reset
            handle_unknown_packet(DCID, Packet, RemoteAddr, State)
    end.

route_preferred(Socket, RemoteAddr, Packet, #listener_state{dcid_len = DCIDLen} = State) ->
    case parse_packet_header(Packet, DCIDLen) of
        {short, DCID, _Rest} ->
            case ets:lookup(State#listener_state.connections, DCID) of
                [{DCID, ConnPid}] ->
                    case admit(ConnPid, State#listener_state.recv_queue_max) of
                        none -> count_recv_drop(1);
                        _ -> ConnPid ! {quic_packet, Packet, RemoteAddr, Socket}
                    end;
                [] ->
                    ok
            end;
        _ ->
            ok
    end.

%% Create a new server-side connection
create_connection(
    Packet,
    DCID,
    Version,
    RemoteAddr,
    #listener_state{
        socket = Socket,
        socket_state = SocketState,
        socket_backend = Backend,
        cid_config = CIDConfig,
        reset_secret = ResetSecret,
        validation = #validation{
            policy = Policy, token_max_age_ms = MaxAge, used_tokens = UsedTokens
        }
    } = State
) ->
    {IP, Port} = RemoteAddr,
    %% Busy, a client without a token gets a Retry rather than a
    %% connection, unless it would be refused once validated anyway.
    Busy =
        (unvalidated_limit_reached(State) orelse connection_limit_reached(false, State)) andalso
            not connection_limit_reached(true, State),
    Policy1 =
        case Busy of
            true -> always;
            false -> Policy
        end,
    case
        decide_address_validation(
            Packet, Version, RemoteAddr, ResetSecret, Policy1, MaxAge, UsedTokens
        )
    of
        {send_retry, ClientSCID, RetryToken} ->
            %% Fresh server-chosen CID the client must use as DCID on
            %% its next Initial.
            RetrySCID =
                case CIDConfig of
                    undefined -> crypto:strong_rand_bytes(8);
                    #cid_config{} -> quic_lb:generate_cid(CIDConfig)
                end,
            RetryPacket = quic_packet:encode_retry(
                DCID, ClientSCID, RetrySCID, RetryToken, Version
            ),
            send_packet(Socket, SocketState, Backend, IP, Port, RetryPacket),
            ok;
        drop ->
            ok;
        spawn_unvalidated when Busy ->
            ok;
        spawn_unvalidated ->
            %% No Retry: the client's DCID is the original; no retry SCID.
            spawn_with_limit(false, DCID, undefined, Packet, DCID, Version, RemoteAddr, State);
        {spawn_validated, OrigDCID, RetrySCID} ->
            spawn_with_limit(true, OrigDCID, RetrySCID, Packet, DCID, Version, RemoteAddr, State)
    end.

spawn_with_limit(Validated, OrigDCID, RetrySCID, Packet, DCID, Version, RemoteAddr, State) ->
    case connection_limit_reached(Validated, State) of
        true ->
            ?LOG_DEBUG(#{what => connection_limit_reached}, ?QUIC_LOG_META),
            send_refusal(?QUIC_CONNECTION_REFUSED, Packet, DCID, Version, RemoteAddr, State);
        false ->
            ok = make_room(State),
            create_connection_unconditional(
                Validated, OrigDCID, RetrySCID, Packet, DCID, Version, RemoteAddr, State
            )
    end.

%% The rows of the connections not admitted yet, as {Since, ConnPid}.
-define(WAITING, [{{'$1', '$2'}, [], [{{'$2', '$1'}}]}]).

%% Optional cap on concurrent connections (`max_connections' option,
%% default `infinity'). A client with a validated address competes only with the other
%% validated connections, so connections that never validate cannot
%% hold the cap.
connection_limit_reached(
    Validated, #listener_state{counted = {Unvalidated, ValidatedTab}, opts = Opts} = State
) ->
    case maps:get(max_connections, Opts, infinity) of
        infinity ->
            false;
        Max when is_integer(Max), Validated ->
            ets:info(ValidatedTab, size) >= Max andalso not can_make_room(State);
        Max when is_integer(Max) ->
            ets:info(ValidatedTab, size) + ets:info(Unvalidated, size) >= Max
    end.

%% At the limit, the connection that has waited longest gives its place up.
make_room(#listener_state{counted = {_, ValidatedTab}, opts = Opts} = State) ->
    %% An atom is greater than any size.
    Full = ets:info(ValidatedTab, size) >= maps:get(max_connections, Opts, infinity),
    case Full andalso ets:select(ValidatedTab, ?WAITING) of
        [_ | _] = Waiting ->
            {_Since, ConnPid} = lists:min(Waiting),
            discard_connection(ConnPid, State);
        _ ->
            ok
    end.

can_make_room(#listener_state{counted = {_, ValidatedTab}, opts = Opts}) ->
    maps:get(replace_waiting, Opts, false) andalso
        ets:select(ValidatedTab, ?WAITING, 1) =/= '$end_of_table'.

unvalidated_limit_reached(#listener_state{max_unvalidated = infinity}) ->
    false;
unvalidated_limit_reached(#listener_state{counted = {Unvalidated, _}, max_unvalidated = Max}) ->
    ets:info(Unvalidated, size) >= Max.

create_connection_unconditional(
    Validated,
    OrigDCID,
    RetrySCID,
    Packet,
    DCID,
    Version,
    RemoteAddr,
    #listener_state{
        socket = Socket,
        socket_state = SocketState,
        socket_backend = Backend,
        tls = #listener_tls{
            cert = Cert,
            cert_chain = CertChain,
            private_key = PrivateKey,
            psks = Psks,
            psk_callback = PskCallback,
            sni_callback = SniCallback,
            alpn_list = ALPNList
        },
        tickets_table = TicketTab,
        connection_handler = ConnHandler,
        cid_config = CIDConfig,
        reset_secret = ResetSecret,
        send_sender = SendSender,
        send_gso_counter = SendGSOCounter,
        opts = Opts
    } = State
) ->
    %% Generate server connection ID (LB-aware if configured)
    ServerCID =
        case CIDConfig of
            undefined -> crypto:strong_rand_bytes(8);
            #cid_config{} -> quic_lb:generate_cid(CIDConfig)
        end,

    %% Start connection process with client's QUIC version.
    %% `reset_secret' is propagated so this connection's
    %% NEW_CONNECTION_ID tokens match the ones the listener will emit
    %% for orphan packets after the connection goes away (RFC 9000
    %% §10.3.2).
    %% Capabilities of the listener's underlying UDP socket. The server
    %% connection uses these to build a per-connection sender socket_state
    %% that reuses the shared socket but owns its own batch buffer (so
    %% each connection's outgoing packets can be coalesced via GSO on
    %% Linux + socket backend, or just in-memory batched otherwise).
    #{gso_supported := ListenerGSO, source := Source} =
        case SocketState of
            undefined -> #{gso_supported => false, source => []};
            _ -> quic_socket:info(SocketState)
        end,
    ConnOpts = #{
        role => server,
        socket => Socket,
        listener_socket_backend => Backend,
        listener_gso_supported => ListenerGSO,
        send_sender => SendSender,
        send_gso_counter => SendGSOCounter,
        send_source => Source,
        remote_addr => RemoteAddr,
        initial_dcid => DCID,
        %% original_destination_connection_id transport param: the client's
        %% DCID before any Retry. Equals DCID when no Retry occurred.
        original_dcid => OrigDCID,
        scid => ServerCID,
        cert => Cert,
        cert_chain => CertChain,
        private_key => PrivateKey,
        psks => Psks,
        psk_callback => PskCallback,
        sni_callback => SniCallback,
        alpn => ALPNList,
        listener => self(),
        ticket_table => TicketTab,
        cid_config => CIDConfig,
        reset_secret => ResetSecret,
        %% The listener already validated the client's token (if any);
        %% skip the per-connection re-validation.
        address_validated => Validated,
        %% retry_source_connection_id (RFC 9000 §7.3): the SCID we put in
        %% the Retry, which is the DCID on this Initial. `undefined' when
        %% no Retry occurred (fresh connection or NEW_TOKEN).
        retry_scid => RetrySCID,
        version => Version
    },

    ?LOG_DEBUG(#{what => creating_connection, dcid => DCID}, ?QUIC_LOG_META),
    case start_connection(maps:merge(Opts, ConnOpts)) of
        {ok, ConnPid} ->
            ?LOG_DEBUG(#{what => connection_created, conn_pid => ConnPid}, ?QUIC_LOG_META),

            %% Register connection ID
            add_cid(DCID, ConnPid, State),
            add_cid(ServerCID, ConnPid, State),
            {Unvalidated, ValidatedTab} = State#listener_state.counted,
            CountTab =
                case Validated of
                    true -> ValidatedTab;
                    false -> Unvalidated
                end,
            ets:insert(
                CountTab,
                case maps:get(replace_waiting, Opts, false) of
                    true -> {ConnPid, erlang:monotonic_time()};
                    false -> {ConnPid}
                end
            ),

            %% The handler runs before the connection sees the packet, so
            %% ownership has moved before the handshake can complete.
            case assign_owner(ConnHandler, ConnPid, DCID) of
                ok ->
                    send_to_connection(ConnPid, Packet, RemoteAddr),
                    {ok, ConnPid};
                {declined, DeclineReason} ->
                    ?LOG_DEBUG(
                        #{
                            what => connection_declined,
                            conn_pid => ConnPid,
                            reason => DeclineReason
                        },
                        ?QUIC_LOG_META
                    ),
                    discard_connection(ConnPid, State),
                    send_refusal(
                        ?QUIC_CONNECTION_REFUSED, Packet, DCID, Version, RemoteAddr, State
                    ),
                    {error, connection_declined};
                {error, HandlerError} ->
                    ?LOG_ERROR(
                        #{
                            what => connection_handler_error,
                            conn_pid => ConnPid,
                            error => HandlerError
                        },
                        ?QUIC_LOG_META
                    ),
                    discard_connection(ConnPid, State),
                    send_refusal(?QUIC_INTERNAL_ERROR, Packet, DCID, Version, RemoteAddr, State),
                    {error, connection_handler_error}
            end;
        {error, system_limit} ->
            ?LOG_DEBUG(#{what => process_limit_reached}, ?QUIC_LOG_META),
            send_refusal(?QUIC_CONNECTION_REFUSED, Packet, DCID, Version, RemoteAddr, State),
            {error, system_limit};
        {error, Reason} ->
            ?LOG_WARNING(#{what => start_connection_failed, reason => Reason}, ?QUIC_LOG_META),
            send_refusal(?QUIC_INTERNAL_ERROR, Packet, DCID, Version, RemoteAddr, State),
            {error, Reason}
    end.

%% At the process limit the spawn raises instead of returning an error.
%% The listener carries every connection it started, so it must not crash.
start_connection(Opts) ->
    try
        quic_connection:start_server(Opts)
    catch
        error:system_limit -> {error, system_limit}
    end.

assign_owner(undefined, _ConnPid, _DCID) ->
    ok;
assign_owner(Handler, ConnPid, DCID) ->
    try call_connection_handler(Handler, ConnPid, DCID) of
        {ok, HandlerPid} when is_pid(HandlerPid) ->
            set_owner(ConnPid, HandlerPid);
        {error, Reason} ->
            {declined, Reason};
        Other ->
            {error, {bad_return, Other}}
    catch
        Class:Reason:Stack ->
            {error, {Class, Reason, Stack}}
    end.

call_connection_handler(Handler, ConnPid, DCID) when is_function(Handler, 2) ->
    Handler(ConnPid, DCID);
call_connection_handler(Handler, ConnPid, _DCID) when is_function(Handler, 1) ->
    Handler(ConnPid).

set_owner(ConnPid, HandlerPid) ->
    try quic:set_owner_sync(ConnPid, HandlerPid) of
        ok -> ok;
        {error, Reason} -> {error, {set_owner, Reason}}
    catch
        exit:Reason -> {error, {set_owner, Reason}}
    end.

%% The listener is the connection's parent, so the exit signal stops it.
discard_connection(ConnPid, State) ->
    cleanup_connection(ConnPid, State),
    exit(ConnPid, shutdown),
    ok.

send_to_connection(ConnPid, Packet, RemoteAddr) ->
    ConnPid ! {quic_packet, Packet, RemoteAddr}.

%% RFC 9000 Section 5.2.2: answer a refused Initial with CONNECTION_CLOSE.
send_refusal(Code, Packet, DCID, Version, {IP, Port}, State) ->
    #listener_state{allowances = {Refusals, _}} = State,
    case parse_initial_token(Packet) of
        {ok, _Token, ClientSCID, DCID} ->
            case refusal_allowed(Refusals, erlang:monotonic_time(second)) of
                true ->
                    #listener_state{
                        socket = Socket, socket_state = SocketState, socket_backend = Backend
                    } = State,
                    Refusal = build_refusal(Code, ClientSCID, DCID, Version),
                    _ = send_packet(Socket, SocketState, Backend, IP, Port, Refusal),
                    ok;
                false ->
                    ok
            end;
        _ ->
            ok
    end.

%% Starts with a window already over, so the first refusal opens one.
new_refusal_allowance() ->
    Ref = atomics:new(2, []),
    atomics:put(Ref, 1, erlang:monotonic_time(second) - 1),
    Ref.

%% At most ?MAX_REFUSALS_PER_SECOND refusals per window; past that, drop.
refusal_allowed(Ref, Now) ->
    allowed(Ref, Now, ?MAX_REFUSALS_PER_SECOND).

allowed(Ref, Window, Max) ->
    case Window =< atomics:get(Ref, 1) of
        true ->
            atomics:add_get(Ref, 2, 1) =< Max;
        false ->
            atomics:put(Ref, 1, Window),
            atomics:put(Ref, 2, 1),
            true
    end.

%% Keyed from the Initial's DCID, the Retry SCID after a Retry.
build_refusal(Code, ClientSCID, DCID, Version) ->
    {Key, IV, HP} = quic_keys:derive_initial_server(DCID, Version),
    Payload = quic_frame:encode({connection_close, transport, Code, 0, <<>>}),
    FirstByte = 16#C0 bor (quic_packet:type_to_bits(initial, Version) bsl 4),
    %% Empty token; Length covers the one-byte PN 0 and the 16-byte tag.
    Prefix =
        <<FirstByte, Version:32, (byte_size(ClientSCID)), ClientSCID/binary, (byte_size(DCID)),
            DCID/binary, 0, (quic_varint:encode(byte_size(Payload) + 1 + 16))/binary>>,
    quic_aead:protect_long_packet(aes_128_gcm, Key, IV, HP, 0, Prefix, Payload).

%%====================================================================
%% Stateless Reset (RFC 9000 Section 10.3)
%%====================================================================

%% Handle packet to unknown connection - potentially send stateless reset
handle_unknown_packet(
    DCID,
    Packet,
    {IP, Port},
    #listener_state{
        socket = Socket,
        socket_state = SocketState,
        socket_backend = Backend,
        reset_secret = Secret,
        allowances = {_, Resets}
    }
) ->
    %% RFC 9000 §10.3: reply to a 1-RTT (short-header) packet we cannot route to
    %% any connection with a stateless reset, so a peer whose connection state we
    %% have lost (e.g. after a restart) tears the connection down and reconnects
    %% instead of retransmitting into a black hole until its idle timer fires.
    %%
    %% Constraints (RFC 9000 §10.3.3):
    %%   * Only short-header packets — long-header (handshake) packets are part of
    %%     connection setup and are handled elsewhere.
    %%   * Only packets larger than 21 bytes, so the reset can be made strictly
    %%     smaller than the trigger (build_stateless_reset/2). This both avoids
    %%     amplification and bounds any reset loop: each reply shrinks until it is
    %%     too small to trigger another, so the exchange terminates.
    %%   * Only when a reset secret is configured, so the token is verifiable by a
    %%     peer that received it during the original handshake.
    %%   * Only within the allowance. A peer whose packet gets no reset sends
    %%     again and is answered in a later window.
    TriggerSize = byte_size(Packet),
    case
        is_short_header_packet(Packet) andalso TriggerSize > 21 andalso is_binary(Secret) andalso
            reset_allowed(Resets, erlang:monotonic_time(millisecond))
    of
        true ->
            Token = compute_stateless_reset_token(Secret, DCID),
            ResetPacket = build_stateless_reset(Token, TriggerSize),
            send_packet(Socket, SocketState, Backend, IP, Port, ResetPacket);
        false ->
            ok
    end.

new_reset_allowance() ->
    Ref = atomics:new(3, []),
    atomics:put(Ref, 1, erlang:monotonic_time(millisecond) div ?RESET_WINDOW_MS - 1),
    atomics:put(Ref, 3, ?RESET_START_CREDIT),
    Ref.

reset_allowed(Ref, NowMs) ->
    allowed(Ref, NowMs div ?RESET_WINDOW_MS, ?MAX_RESETS_PER_WINDOW) orelse
        (atomics:get(Ref, 3) > 0 andalso atomics:sub(Ref, 3, 1) =:= ok).

%% Decide whether a freshly arrived Initial gets a Retry, spawns a
%% validated connection, or spawns an unvalidated one per the
%% listener's `address_validation' policy.
%%
%% The caller passes the *whole* Initial packet; this helper peels the
%% Long Header off and inspects the Token field.
%%
%% Returns:
%%   spawn_unvalidated — policy is `never', or a fun that answered `false',
%%     and the Initial carries no valid Retry token; pass through.
%%   spawn_validated   — token present + signature + addr + freshness
%%     all validated; connection is exempt from re-validation.
%%   {send_retry, ClientSCID, Token} — emit a Retry addressed back to
%%     ClientSCID (which we took from the Initial's SCID) carrying
%%     Token for the client to echo back.
%%   drop — the Token field cannot be read; no Retry, no connection.
decide_address_validation(Packet, _Version, Addr, Secret, never, MaxAge, _UsedTokens) ->
    %% A `never' listener sends a Retry while it is busy, and the client
    %% comes back with the token after it may have stopped being busy.
    case parse_initial_token(Packet) of
        {ok, Token, _ClientSCID, RetriedDCID} when Token =/= <<>> ->
            case validate_initial_token(Secret, Token, Addr, MaxAge) of
                {ok, #{kind := retry, odcid := OrigDCID}} ->
                    {spawn_validated, OrigDCID, RetriedDCID};
                _ ->
                    spawn_unvalidated
            end;
        _ ->
            spawn_unvalidated
    end;
decide_address_validation(Packet, Version, Addr, Secret, always, MaxAge, UsedTokens) ->
    decide_address_validation(
        Packet, Version, Addr, Secret, fun(_) -> true end, MaxAge, UsedTokens
    );
decide_address_validation(Packet, _Version, Addr, Secret, Ask, MaxAge, UsedTokens) when
    is_function(Ask, 1)
->
    %% `always' asks nothing and answers `true'. A fun is asked only for an
    %% Initial without a valid token; one with a valid token never reaches
    %% it, and neither does one whose Token field cannot be read.
    case parse_initial_token(Packet) of
        {ok, <<>>, ClientSCID, ODCID} ->
            %% No token → mint one and require the client to echo it.
            retry_or_spawn(Ask, Secret, Addr, ODCID, ClientSCID);
        {ok, Token, ClientSCID, RetriedDCID} ->
            case use_token(Secret, Token, Addr, MaxAge, UsedTokens) of
                {ok, #{kind := retry, odcid := OrigDCID}} ->
                    %% A Retry happened: the original DCID comes from the
                    %% token (RFC 9000 §7.3), and the Initial's DCID is the
                    %% RetrySCID we issued.
                    {spawn_validated, OrigDCID, RetriedDCID};
                {ok, #{kind := new_token}} ->
                    %% NEW_TOKEN from a prior session, no Retry: the
                    %% Initial's DCID is the original; no retry SCID.
                    {spawn_validated, RetriedDCID, undefined};
                {error, _} ->
                    retry_or_spawn(Ask, Secret, Addr, RetriedDCID, ClientSCID)
            end;
        {error, _} ->
            drop
    end.

retry_or_spawn(Ask, Secret, Addr, ODCID, ClientSCID) ->
    case Ask(Addr) of
        true ->
            Token = quic_address_token:encode_retry(
                Secret, Addr, ODCID, erlang:system_time(millisecond)
            ),
            {send_retry, ClientSCID, Token};
        false ->
            spawn_unvalidated
    end.

%% The `address_validation' fun runs in the listener, so while it runs
%% the listener serves nothing else and the fun's state is its own to
%% keep. A fun that crashes, or answers anything but a boolean, counts as
%% `true': better a Retry than an unvalidated connection for a decision
%% that failed. The failure is logged at most once per second per
%% listener, with the stack's arguments left out.
guard_decision(Ask) when is_function(Ask, 1) ->
    Logs = new_refusal_allowance(),
    fun(Addr) ->
        try Ask(Addr) of
            Answer when is_boolean(Answer) ->
                Answer;
            Other ->
                log_decision_failure(Logs, #{
                    reason => bad_return, returned => quic_redact:error_tag(Other)
                }),
                true
        catch
            Class:Reason:Stack ->
                log_decision_failure(Logs, #{
                    class => Class,
                    reason => quic_redact:error_tag(Reason),
                    stacktrace => quic_redact:stack(Stack)
                }),
                true
        end
    end;
guard_decision(Policy) ->
    Policy.

log_decision_failure(Logs, Details) ->
    case allowed(Logs, erlang:monotonic_time(second), 1) of
        true -> ?LOG_WARNING(Details#{what => address_validation_failed}, ?QUIC_LOG_META);
        false -> ok
    end.

%% Extract the Token field from a Long Header Initial packet. Also
%% returns the client's SCID and the DCID (which the client chose as
%% the original destination CID before any retry).
parse_initial_token(
    <<FirstByte, Version:32, DCIDLen:8, DCID:DCIDLen/binary, SCIDLen:8, SCID:SCIDLen/binary,
        Rest/binary>>
) when
    FirstByte band 16#C0 =:= 16#C0
->
    try
        %% Accept only Initial packets; the type bits differ per version.
        initial = quic_packet:bits_to_type((FirstByte bsr 4) band 2#11, Version),
        {TokenLen, Rest1} = quic_varint:decode(Rest),
        <<Token:TokenLen/binary, _/binary>> = Rest1,
        {ok, Token, SCID, DCID}
    catch
        _:_ -> {error, malformed_initial}
    end;
parse_initial_token(_) ->
    {error, not_initial}.

%% A NEW_TOKEN token counts once: a client that sends it again is
%% treated as one without a valid token.
use_token(Secret, Token, Addr, MaxAge, UsedTokens) ->
    case validate_initial_token(Secret, Token, Addr, MaxAge) of
        {ok, #{kind := new_token} = Decoded} ->
            case quic_address_token:first_use(UsedTokens, Token, Decoded, MaxAge) of
                true -> {ok, Decoded};
                false -> {error, token_used}
            end;
        Result ->
            Result
    end.

validate_initial_token(Secret, Token, Addr, MaxAge) ->
    case quic_address_token:decode(Secret, Token) of
        {ok, Decoded} ->
            case quic_address_token:matches_addr(Decoded, Addr) of
                true -> validate_token_age(Decoded, MaxAge);
                false -> {error, address_mismatch}
            end;
        {error, _} = Err ->
            Err
    end.

%% RFC 9000 Section 8.1.3: a Retry token comes straight back, so it is
%% accepted only briefly; a NEW_TOKEN token lasts `MaxAge'.
validate_token_age(#{kind := Kind} = Decoded, MaxAge0) ->
    MaxAge =
        case Kind of
            retry -> min(MaxAge0, ?RETRY_TOKEN_MAX_AGE_MS);
            new_token -> MaxAge0
        end,
    case quic_address_token:validate(Decoded, #{max_age_ms => MaxAge}) of
        ok -> {ok, Decoded};
        {error, _} = Err -> Err
    end.

%% Send a packet using the appropriate backend.
%% Listener self-sends are one-shot control-plane packets (version
%% negotiation, retry, stateless reset) that never benefit from
%% batching. Uses send_immediate/4 on the socket backend to bypass the
%% batch buffer entirely. Both branches return ok | {error, Reason} and
%% log the error at WARNING level so operators see it even when the
%% Retry / Stateless Reset call sites discard the return value.
send_packet(_Socket, SocketState, socket, IP, Port, Packet) when SocketState =/= undefined ->
    case quic_socket:send_immediate(SocketState, IP, Port, Packet) of
        {ok, _} ->
            ok;
        {error, Reason} = Err ->
            ?LOG_DEBUG(
                #{
                    what => listener_send_failed,
                    backend => socket,
                    reason => Reason,
                    peer => {IP, Port},
                    size => iolist_size(Packet)
                },
                ?QUIC_LOG_META
            ),
            Err
    end;
send_packet(Socket, _SocketState, gen_udp, IP, Port, Packet) ->
    case gen_udp:send(Socket, IP, Port, Packet) of
        ok ->
            ok;
        {error, Reason} = Err ->
            ?LOG_DEBUG(
                #{
                    what => listener_send_failed,
                    backend => gen_udp,
                    reason => Reason,
                    peer => {IP, Port},
                    size => iolist_size(Packet)
                },
                ?QUIC_LOG_META
            ),
            Err
    end.

%% Check if a packet might be a stateless reset
%% RFC 9000 Section 10.3: A reset looks like a short header packet
%% ending with a 16-byte token
%% RFC 9000 §17.3: a short header has the most-significant bit of the first byte
%% clear (long headers set it). 1-RTT packets and stateless resets use short
%% headers; Initial/Handshake/Retry/0-RTT use long headers.
is_short_header_packet(<<0:1, _/bitstring>>) ->
    true;
is_short_header_packet(_) ->
    false.

%% Compute stateless reset token from secret and CID
%% RFC 9000 Section 10.3.2: Token = HMAC(secret, CID)[0:16]
compute_stateless_reset_token(Secret, CID) ->
    <<Token:16/binary, _/binary>> = crypto:mac(hmac, sha256, Secret, CID),
    Token.

%% Build a stateless reset packet
%% RFC 9000 Section 10.3: Looks like a short header packet with random bytes
%% followed by the 16-byte stateless reset token
build_stateless_reset(Token, TriggerSize) ->
    %% Smaller than the trigger (RFC 9000 Section 10.3.3), and exactly one
    %% byte shorter for a trigger of 43 bytes or less (Section 10.3).
    ResetSize =
        case TriggerSize =< 43 of
            true -> TriggerSize - 1;
            false -> rand:uniform(20) + 21
        end,
    %% Unpredictable bits with fixed bit = 1 (first bit = 0 for short header)

    % 1 byte header + 16 byte token
    RandomLen = ResetSize - 17,
    RandomBytes = crypto:strong_rand_bytes(RandomLen),
    %% First byte: 0|1|XXXX = short header with fixed bit set
    %% Use random bits for rest to be unpredictable
    <<FirstRandom:6, _:2>> = crypto:strong_rand_bytes(1),
    FirstByte = (0 bsl 7) bor (1 bsl 6) bor FirstRandom,
    <<FirstByte, RandomBytes/binary, Token/binary>>.
