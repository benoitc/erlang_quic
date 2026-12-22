%%% -*- erlang -*-
%%%
%%% On a node at its process limit a listener refuses a new connection
%%% (RFC 9000 Section 5.2.2) and keeps the ones it has.

-module(quic_listener_process_limit_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(DCID, <<"dcid0001">>).
-define(SCID, <<"client01">>).

%% Called on the peer node
-export([at_the_limit/1, log/2]).

listener_survives_the_process_limit_test_() ->
    {timeout, 60, fun() ->
        CertAndKey = quic_test_echo_server:cert_and_key(),
        {ok, Peer, _} = peer:start_link(#{
            connection => standard_io,
            args => ["+P", "1024", "-pa" | code:get_path()]
        }),
        try
            ?assertEqual(
                #{
                    refused => true,
                    logged => [],
                    listener => true,
                    connection => true,
                    next_client => connected
                },
                peer:call(Peer, ?MODULE, at_the_limit, [CertAndKey], 30000)
            )
        after
            peer:stop(Peer)
        end
    end}.

at_the_limit({Cert, Key}) ->
    ok = logger:set_primary_config(level, notice),
    ok = logger:remove_handler(default),
    ok = logger:add_handler(?MODULE, ?MODULE, #{config => self()}),
    {ok, _} = application:ensure_all_started(quic),
    {ok, _} = quic:start_server(?MODULE, 0, #{cert => Cert, key => Key, alpn => [<<"echo">>]}),
    {ok, Port} = quic:get_server_port(?MODULE),
    {ok, #{pid := Sup}} = quic_server_registry:lookup(?MODULE),
    [Listener] = quic_listener_sup:get_listeners(Sup),
    connected = connect(Port),
    {ok, [Conn]} = quic:get_server_connections(?MODULE),
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}]),
    Fillers = fill([]),
    ok = gen_udp:send(Sock, {127, 0, 0, 1}, Port, initial()),
    Refusal = quic_listener:build_refusal(
        ?QUIC_CONNECTION_REFUSED, ?SCID, ?DCID, ?QUIC_VERSION_1
    ),
    Refused =
        case gen_udp:recv(Sock, 0, 5000) of
            {ok, {_, _, Refusal}} -> true;
            Other -> Other
        end,
    Logged = logged(),
    [exit(P, kill) || {P, _} <- Fillers],
    [
        receive
            {'DOWN', Ref, process, _, _} -> ok
        end
     || {_, Ref} <- Fillers
    ],
    #{
        refused => Refused,
        logged => Logged,
        listener => is_process_alive(Listener),
        connection => is_process_alive(Conn),
        next_client => connect(Port)
    }.

%% The runtime logs each failed spawn itself.
log(#{msg := Msg, meta := #{domain := [erlang_quic | _]}}, #{config := Pid}) ->
    Pid ! {logged, Msg};
log(_, _) ->
    ok.

logged() ->
    receive
        {logged, Msg} -> [Msg | logged()]
    after 0 -> []
    end.

fill(Acc) ->
    try spawn_monitor(fun() -> timer:sleep(infinity) end) of
        Filler -> fill([Filler | Acc])
    catch
        error:system_limit -> Acc
    end.

initial() ->
    Head = <<16#C0, ?QUIC_VERSION_1:32, 8, ?DCID/binary, 8, ?SCID/binary, 0>>,
    Rest = 1200 - byte_size(Head) - 2,
    <<Head/binary, (quic_varint:encode(Rest))/binary, 0:(Rest * 8)>>.

connect(Port) ->
    {ok, Conn} = quic:connect(
        <<"127.0.0.1">>, Port, #{verify => false, alpn => [<<"echo">>]}, self()
    ),
    receive
        {quic, Conn, {connected, _}} -> connected;
        {quic, Conn, {closed, Reason}} -> {closed, Reason}
    after 5000 -> timeout
    end.
