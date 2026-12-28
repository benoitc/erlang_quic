%%% -*- erlang -*-
%%%
%%% QUIC Interop Runner Server
%%% https://github.com/quic-interop/quic-interop-runner
%%%
%%% Copyright (c) 2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @doc Interop runner server for QUIC compliance testing.
%%%
%%% Environment variables:
%%%   TESTCASE - Test case name (handshake, transfer, retry, etc.)
%%%   SSLKEYLOGFILE - Optional file for TLS key logging
%%%
%%% The server serves files from /www directory and uses certificates
%%% from /certs directory (cert.pem, priv.key).

-module(quic_interop_server).

-export([main/1]).

%% Used by quic_interop_server_batch_SUITE.
-export([spawn_handler/4]).
-export([read_www_file/2]).

%% Suppress dialyzer warnings for escript functions that call halt()
-dialyzer({nowarn_function, [main/1, run_server/4]}).
-dialyzer({nowarn_function, [run_h3_server/4, run_hq_server/5]}).

-define(EXIT_SUCCESS, 0).
-define(EXIT_FAILURE, 1).
-define(EXIT_UNSUPPORTED, 127).
-define(PREFERRED_PORT, 4433).

%% Supported test cases
-define(SUPPORTED_TESTS, [
    "handshake",
    "transfer",
    "retry",
    "keyupdate",
    "chacha20",
    "multiconnect",
    "v2",
    "resumption",
    "zerortt",
    "connectionmigration",
    "http3",
    %% Passive robustness cases: the simulator induces the loss,
    %% corruption, latency or rebinding; the endpoint just transfers.
    "longrtt",
    "blackhole",
    "amplificationlimit",
    "handshakeloss",
    "transferloss",
    "handshakecorruption",
    "transfercorruption",
    "rebind-port",
    "rebind-addr"
]).

main(_Args) ->
    %% Start required applications. The quic app supervision matters:
    %% the resumption ticket table is owned by the server registry, and
    %% without it the table dies with the first connection that created
    %% it, so a client resuming after a pause never finds its ticket.
    application:ensure_all_started(crypto),
    application:ensure_all_started(ssl),
    application:ensure_all_started(quic),

    %% Get environment variables
    TestCase = os:getenv("TESTCASE", "handshake"),
    CertsDir = os:getenv("CERTS", "/certs"),
    WwwDir = os:getenv("WWW", "/www"),
    Port = list_to_integer(os:getenv("PORT", "443")),

    io:format("QUIC Interop Server~n"),
    io:format("  Test case: ~s~n", [TestCase]),
    io:format("  Port: ~p~n", [Port]),
    io:format("  Certs: ~s~n", [CertsDir]),
    io:format("  WWW: ~s~n", [WwwDir]),

    %% Check if test case is supported
    case lists:member(TestCase, ?SUPPORTED_TESTS) of
        false ->
            io:format("Test case ~s not supported~n", [TestCase]),
            halt(?EXIT_UNSUPPORTED);
        true ->
            run_server(TestCase, Port, CertsDir, WwwDir)
    end.

run_server(TestCase, Port, CertsDir, WwwDir) ->
    %% Load certificates
    CertFile = filename:join(CertsDir, "cert.pem"),
    KeyFile = filename:join(CertsDir, "priv.key"),

    case {file:read_file(CertFile), file:read_file(KeyFile)} of
        {{ok, CertPem}, {ok, KeyPem}} ->
            %% Decode PEM to DER. The amplificationlimit case hands the
            %% server a 9-deep chain in cert.pem; leaf first, then the
            %% intermediates in order.
            [CertDer | CertChain] = [
                D
             || {'Certificate', D, not_encrypted} <- public_key:pem_decode(CertPem)
            ],
            PrivateKey = decode_private_key(KeyPem),

            case TestCase of
                "http3" ->
                    run_h3_server(Port, {CertDer, CertChain}, PrivateKey, WwwDir);
                _ ->
                    run_hq_server(TestCase, Port, {CertDer, CertChain}, PrivateKey, WwwDir)
            end;
        _ ->
            io:format("Failed to read certificates~n"),
            halt(?EXIT_FAILURE)
    end.

%% The http3 case serves real HTTP/3 (RFC 9114) through quic_h3; every
%% other case speaks hq-interop over a bare listener.
run_h3_server(Port, {CertDer, CertChain}, PrivateKey, WwwDir) ->
    Handler = fun(Conn, StreamId, _Method, Path, _Headers) ->
        serve_h3_request(Conn, StreamId, Path, WwwDir)
    end,
    case
        quic_h3:start_server(interop_h3, Port, #{
            cert => CertDer,
            cert_chain => CertChain,
            key => PrivateKey,
            handler => Handler
        })
    of
        {ok, _} ->
            io:format("H3 server listening on port ~p~n", [Port]),
            receive
                stop -> halt(?EXIT_SUCCESS)
            end;
        {error, Reason} ->
            io:format("Failed to start H3 server: ~p~n", [Reason]),
            halt(?EXIT_FAILURE)
    end.

serve_h3_request(Conn, StreamId, Path, WwwDir) ->
    CleanPath =
        case Path of
            <<"/", Rest/binary>> -> Rest;
            _ -> Path
        end,
    case read_www_file(WwwDir, binary_to_list(CleanPath)) of
        {ok, Content} ->
            io:format("h3: 200 ~s (~p bytes)~n", [Path, byte_size(Content)]),
            quic_h3:respond(Conn, StreamId, 200, [], Content);
        {error, _} ->
            io:format("h3: 404 ~s~n", [Path]),
            quic_h3:respond(Conn, StreamId, 404, [], <<"not found">>)
    end.

run_hq_server(TestCase, Port, CertDer, PrivateKey, WwwDir) ->
    %% Build server options
    Opts = build_server_opts(TestCase, CertDer, PrivateKey, WwwDir),

    %% The runner gives the ipv6 case TESTCASE=transfer, so every case
    %% also listens on IPv6 when the host has it.
    V6Opts = Opts#{extra_socket_opts => [inet6, {ipv6_v6only, true}]},
    case quic_listener:start_link(Port, Opts) of
        {ok, Listener} ->
            Listener6 =
                case dual_stack(Opts) of
                    true ->
                        [];
                    false ->
                        case quic_listener:start_link(Port, V6Opts) of
                            {ok, L6} ->
                                [L6];
                            {error, V6Reason} ->
                                io:format("No IPv6 listener: ~p~n", [V6Reason]),
                                []
                        end
                end,
            warm_up(Port),
            io:format("Server listening on port ~p~n", [Port]),

            %% Wait forever (or until killed)
            receive
                stop ->
                    lists:foreach(fun quic_listener:stop/1, [Listener | Listener6]),
                    halt(?EXIT_SUCCESS)
            end;
        Failed ->
            io:format("Failed to start listener: ~p~n", [Failed]),
            halt(?EXIT_FAILURE)
    end.

dual_stack(Opts) ->
    lists:member({ipv6_v6only, false}, maps:get(extra_socket_opts, Opts, [])).

%% The first handshake in a fresh node runs 15 to 45 ms slower than the
%% rest, loading code and initialising crypto. Clients the runner moves
%% to another port during the handshake miss a ServerHello that late, so
%% one handshake over loopback goes first.
warm_up(Port) ->
    Opts = #{verify => false, alpn => [<<"hq-interop">>]},
    case quic:connect(<<"127.0.0.1">>, Port, Opts, self()) of
        {ok, Conn} ->
            receive
                {quic, Conn, {connected, _}} -> ok
            after 2000 -> ok
            end,
            quic:close(Conn, normal);
        {error, _} ->
            ok
    end.

build_server_opts(TestCase, {Cert, CertChain}, Key, WwwDir) ->
    BaseOpts = #{
        cert => Cert,
        cert_chain => CertChain,
        key => Key,
        alpn => [<<"hq-interop">>, <<"h3">>],
        %% The blackhole case blacks the network out on purpose and
        %% expects the connection to outlast it.
        disconnect_timeout => infinity,
        %% xquic keeps up to 128 requests open and gives up on one that
        %% finds the stream limit reached instead of waiting for
        %% MAX_STREAMS. The runner fails a server that starts above 1000
        %% in the multiplexing case, which the server sees as `transfer'.
        max_streams_bidi => 1000,
        connection_handler => fun(ConnPid, Conn) ->
            spawn_handler(ConnPid, Conn, WwwDir, TestCase)
        end
    },

    %% Test case specific options
    case TestCase of
        "retry" ->
            %% The listener reads address_validation; `retry' was set here
            %% but nothing ever looked at it, so no Retry was sent.
            BaseOpts#{address_validation => always};
        "chacha20" ->
            BaseOpts#{ciphers => [chacha20_poly1305]};
        "v2" ->
            BaseOpts#{versions => [16#6b3343cf, 16#00000001]};
        "connectionmigration" ->
            %% The client reaches server46 on either family and moves to
            %% the preferred address, on another port as the other
            %% implementations do it.
            Preferred = [
                {Family, {IP, ?PREFERRED_PORT}}
             || {Family, IP} <- host_addresses()
            ],
            maps:merge(
                BaseOpts#{extra_socket_opts => [inet6, {ipv6_v6only, false}]},
                maps:from_list(Preferred)
            );
        _ ->
            BaseOpts
    end.

%% The host's first global address of each family it has.
host_addresses() ->
    {ok, Ifs} = inet:getifaddrs(),
    Addrs = [A || {_, Props} <- Ifs, {addr, A} <- Props],
    V4 = [A || {X, _, _, _} = A <- Addrs, X =/= 127],
    V6 = [
        A
     || {X, _, _, _, _, _, _, _} = A <- Addrs,
        X band 16#ffc0 =/= 16#fe80,
        A =/= {0, 0, 0, 0, 0, 0, 0, 1}
    ],
    [{preferred_ipv4, A} || A <- lists:sublist(V4, 1)] ++
        [{preferred_ipv6, A} || A <- lists:sublist(V6, 1)].

%% Decode PEM-encoded private key to internal format
decode_private_key(PemData) ->
    %% A key file may carry more than the key: `openssl ecparam -genkey',
    %% which is how the interop runner generates its certificates, emits
    %% EC PARAMETERS ahead of EC PRIVATE KEY. Pick the key entry out of
    %% the list rather than insisting the file holds exactly one.
    case [E || {Type, _, _} = E <- public_key:pem_decode(PemData), is_key_entry(Type)] of
        [{Type, Der, _} | _] ->
            decode_key_entry(Type, Der);
        [] ->
            error(invalid_private_key)
    end.

is_key_entry('RSAPrivateKey') -> true;
is_key_entry('DSAPrivateKey') -> true;
is_key_entry('ECPrivateKey') -> true;
is_key_entry('PrivateKeyInfo') -> true;
is_key_entry(_) -> false.

decode_key_entry('RSAPrivateKey', Der) ->
    public_key:der_decode('RSAPrivateKey', Der);
decode_key_entry('ECPrivateKey', Der) ->
    public_key:der_decode('ECPrivateKey', Der);
decode_key_entry('PrivateKeyInfo', Der) ->
    %% PKCS#8 format - public_key:der_decode handles extraction automatically
    public_key:der_decode('PrivateKeyInfo', Der);
decode_key_entry(Type, _Der) ->
    error({unsupported_key_type, Type}).

spawn_handler(ConnPid, _DCID, WwwDir, TestCase) ->
    %% The arity-2 connection_handler is called as Fun(ConnPid, DCID); the
    %% connection handle in every quic message and API call is the pid.
    HandlerPid = spawn(fun() ->
        connection_handler(ConnPid, WwwDir, TestCase)
    end),
    {ok, HandlerPid}.

connection_handler(Conn, WwwDir, TestCase) ->
    io:format("Handler started, waiting for messages...~n"),
    connection_handler(Conn, WwwDir, TestCase, #{}).

%% A request may arrive split across several STREAM frames, so buffer per
%% stream until FIN before parsing. Serving each fragment as if it were a
%% whole request answered twice on one stream: two responses, two FINs at
%% different offsets, and a correct peer kills the connection with
%% FINAL_SIZE_ERROR.
connection_handler(Conn, WwwDir, TestCase, Bufs) ->
    receive
        {quic, Conn, {connected, Info}} ->
            io:format("Handler got connected: ~p~n", [Info]),
            connection_handler(Conn, WwwDir, TestCase, Bufs);
        {quic, Conn, {stream_opened, StreamId}} ->
            io:format("Handler got stream_opened: ~p~n", [StreamId]),
            connection_handler(Conn, WwwDir, TestCase, Bufs);
        {quic, Conn, {stream_data, StreamId, Data, Fin}} ->
            {Bufs1, Ready} = drain_requests(
                Conn, buffer_stream_data(Bufs, StreamId, Data, Fin, [])
            ),
            serve_requests(Conn, lists:reverse(Ready), WwwDir, TestCase),
            connection_handler(Conn, WwwDir, TestCase, Bufs1);
        {quic, Conn, {closed, Reason}} ->
            io:format("Handler got closed: ~p~n", [Reason]),
            ok;
        Other ->
            io:format("Handler got unexpected: ~p~n", [Other]),
            connection_handler(Conn, WwwDir, TestCase, Bufs)
    after 60000 ->
        io:format("Handler timeout~n"),
        ok
    end.

buffer_stream_data(Bufs, StreamId, Data, Fin, Ready) ->
    Acc = [maps:get(StreamId, Bufs, []) | Data],
    case Fin of
        true -> {maps:remove(StreamId, Bufs), [{StreamId, iolist_to_binary(Acc)} | Ready]};
        false -> {Bufs#{StreamId => Acc}, Ready}
    end.

%% Requests already queued are answered together: the responses are
%% handed to the connection while it is suspended, so it takes them as
%% one batch and they share packets.
drain_requests(Conn, {Bufs, Ready}) ->
    receive
        {quic, Conn, {stream_data, StreamId, Data, Fin}} ->
            drain_requests(Conn, buffer_stream_data(Bufs, StreamId, Data, Fin, Ready))
    after 0 ->
        {Bufs, Ready}
    end.

serve_requests(_Conn, [], _WwwDir, _TestCase) ->
    ok;
serve_requests(Conn, Requests, WwwDir, TestCase) ->
    Responses = [{Sid, serve_request(Conn, Sid, Req, WwwDir, TestCase)} || {Sid, Req} <- Requests],
    ok = sys:suspend(Conn),
    [quic:send_data_async(Conn, Sid, Body, true) || {Sid, Body} <- Responses],
    ok = sys:resume(Conn).

serve_request(Conn, StreamId, Data, WwwDir, TestCase) ->
    io:format("handle_request: stream=~p data=~p~n", [StreamId, Data]),
    %% Parse simple HTTP/0.9 request: "GET /path\r\n"
    case parse_request(Data) of
        {ok, Path} ->
            io:format("Parsed request path: ~p~n", [Path]),
            %% Handle key update test
            case TestCase of
                "keyupdate" ->
                    quic_connection:key_update(Conn);
                _ ->
                    ok
            end,

            %% Serve file
            io:format("Reading file: ~p~n", [Path]),
            case read_www_file(WwwDir, Path) of
                {ok, Content} ->
                    io:format("Sending ~p bytes on stream ~p~n", [byte_size(Content), StreamId]),
                    Content;
                {error, ReadErr} ->
                    io:format("File read error: ~p, sending 404~n", [ReadErr]),
                    <<"404 Not Found">>
            end;
        error ->
            io:format("Parse error, sending 400~n"),
            <<"400 Bad Request">>
    end.

-spec read_www_file(file:name_all(), file:name_all()) -> {ok, binary()} | {error, term()}.
read_www_file(WwwDir, Path) ->
    case filelib:safe_relative_path(Path, WwwDir) of
        unsafe -> {error, eacces};
        Safe -> file:read_file(filename:join(WwwDir, Safe))
    end.

parse_request(Data) ->
    case binary:split(Data, <<"\r\n">>) of
        [RequestLine | _] ->
            case binary:split(RequestLine, <<" ">>, [global]) of
                [<<"GET">>, Path | _] ->
                    %% Remove leading slash for file path
                    CleanPath =
                        case Path of
                            <<"/">> -> <<"index.html">>;
                            <<"/", Rest/binary>> -> Rest;
                            _ -> Path
                        end,
                    {ok, binary_to_list(CleanPath)};
                _ ->
                    error
            end;
        _ ->
            error
    end.
