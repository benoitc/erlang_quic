%%% -*- erlang -*-
%%%
%%% "If a client receives packets from an unknown server address, the
%%% client MUST discard these packets" (RFC 9000 Section 9).
%%%
%%% The client dials a relay in front of the server. The relay passes the
%%% server's datagrams on from the address the client dialed, or from
%%% another one.

-module(quic_unknown_server_address_tests).

-include_lib("eunit/include/eunit.hrl").

handshake_from_another_address_test_() ->
    [{timeout, 30, fun() -> handshake(Backend) end} || Backend <- [gen_udp, socket]].

handshake(Backend) ->
    with_relay(other, fun(Relay, Port, Other) ->
        Conn = connect(Port, Backend),
        ?assertEqual(timeout, event(Conn, connected, 1000)),
        %% The same datagrams are good from where they should come from.
        Relay ! {from, dialed},
        ?assertMatch({connected, _}, event(Conn, connected, 10000)),
        ?assertEqual(0, received(Other)),
        quic:close(Conn)
    end).

data_from_another_address_test_() ->
    [{timeout, 30, fun() -> data(Backend) end} || Backend <- [gen_udp, socket]].

data(Backend) ->
    with_relay(dialed, fun(Relay, Port, Other) ->
        Conn = connect(Port, Backend),
        ?assertMatch({connected, _}, event(Conn, connected, 5000)),
        ?assertEqual(<<"one">>, echo(Conn, <<"one">>, 5000)),
        Relay ! {from, other},
        ?assertEqual(timeout, echo(Conn, <<"two">>, 1000)),
        Relay ! {from, dialed},
        %% Lost data is sent again, so nothing is missing afterwards.
        ?assertMatch({stream_data, _, <<"two">>, _}, event(Conn, stream_data, 10000)),
        ?assertEqual(0, received(Other)),
        quic:close(Conn)
    end).

%% The addresses an adapter reports are its own business.
adapter_addresses_are_not_checked_test_() ->
    {timeout, 30, fun() ->
        with_server(fun(Port) ->
            Ref = make_ref(),
            Bridge = spawn_link(fun() -> bridge(Ref) end),
            Send = fun(IP, P, Data) ->
                Bridge ! {out, self(), IP, P, Data},
                ok
            end,
            Adapter = #{send_fun => Send, socket_ref => Ref},
            {ok, Conn} = quic:connect(
                "127.0.0.1",
                Port,
                (opts())#{socket_backend => adapter, socket_adapter => Adapter},
                self()
            ),
            ?assertMatch({connected, _}, event(Conn, connected, 5000)),
            quic:close(Conn)
        end)
    end}.

%%====================================================================
%% Helpers
%%====================================================================

opts() ->
    #{alpn => [<<"echo">>], verify => false}.

connect(Port, Backend) ->
    {ok, Conn} = quic:connect("127.0.0.1", Port, (opts())#{socket_backend => Backend}, self()),
    Conn.

echo(Conn, Data, Wait) ->
    {ok, Id} = quic:open_stream(Conn),
    ok = quic:send_data(Conn, Id, Data, false),
    case event(Conn, stream_data, Wait) of
        {stream_data, Id, Echoed, _} -> Echoed;
        timeout -> timeout
    end.

event(Conn, Type, Wait) ->
    receive
        {quic, Conn, Event} when element(1, Event) =:= Type -> Event
    after Wait -> timeout
    end.

%% Datagrams the client sent to the other address.
received(Other) ->
    case gen_udp:recv(Other, 0, 200) of
        {ok, _} -> 1 + received(Other);
        {error, timeout} -> 0
    end.

with_server(F) ->
    {ok, #{port := Port} = Server} = quic_test_echo_server:start(),
    try
        F(Port)
    after
        quic_test_echo_server:stop(Server)
    end.

with_relay(From, F) ->
    with_server(fun(ServerPort) ->
        Ip = [binary, {ip, {127, 0, 0, 1}}],
        {ok, Other} = gen_udp:open(0, [{active, false} | Ip]),
        Test = self(),
        Relay = spawn_link(fun() ->
            {ok, Dialed} = gen_udp:open(0, [{active, true} | Ip]),
            {ok, Up} = gen_udp:open(0, [{active, true} | Ip]),
            Test ! {relay_port, element(2, inet:port(Dialed))},
            relay(#{dialed => Dialed, other => Other, up => Up, server => ServerPort}, From, none)
        end),
        receive
            {relay_port, Port} -> F(Relay, Port, Other)
        end,
        unlink(Relay),
        exit(Relay, kill),
        gen_udp:close(Other)
    end).

relay(#{dialed := Dialed, up := Up, server := Server} = R, From, Client) ->
    receive
        {from, New} ->
            relay(R, New, Client);
        {udp, Dialed, _, Port, Data} ->
            ok = gen_udp:send(Up, {127, 0, 0, 1}, Server, Data),
            relay(R, From, Port);
        {udp, Up, _, _, Data} ->
            ok = gen_udp:send(map_get(From, R), {127, 0, 0, 1}, Client, Data),
            relay(R, From, Client)
    end.

bridge(Ref) ->
    {ok, Socket} = gen_udp:open(0, [binary, {active, true}]),
    bridge(Ref, Socket, none).

bridge(Ref, Socket, Conn) ->
    receive
        {out, From, IP, Port, Data} ->
            ok = gen_udp:send(Socket, IP, Port, Data),
            bridge(Ref, Socket, From);
        {udp, Socket, _IP, _Port, Data} ->
            Conn ! {udp, Ref, {192, 0, 2, 1}, 1, Data},
            bridge(Ref, Socket, Conn)
    end.
