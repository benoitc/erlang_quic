%%% -*- erlang -*-
%%%
%%% A listener bound to all addresses answers from the one the client sent
%%% to: a client drops packets from any other (RFC 9000 Section 9).
%%%
%%% 127.0.0.2 needs no setup on Linux, and the kernel's own choice for an
%%% answer to 127.0.0.1 is 127.0.0.1.

-module(quic_listener_local_address_tests).

-include_lib("eunit/include/eunit.hrl").

-define(SECOND, {127, 0, 0, 2}).

local_address_test_() ->
    case os:type() of
        {unix, linux} -> tests();
        _ -> []
    end.

tests() ->
    [
        {"echo", {timeout, 60, fun() -> echo(#{}, ?SECOND) end}},
        {"echo without a shared batch",
            {timeout, 60, fun() ->
                echo(#{server_send_batching => false}, ?SECOND)
            end}},
        {"echo after a Retry",
            {timeout, 60, fun() ->
                echo(#{address_validation => always}, ?SECOND)
            end}},
        {"echo with a pool", {timeout, 60, fun() -> echo(#{pool_size => 2}, ?SECOND) end}},
        {"wildcard given as an address",
            {timeout, 60, fun() ->
                echo(#{extra_socket_opts => [{ip, {0, 0, 0, 0}}]}, ?SECOND)
            end}},
        {"IPv4 client of an IPv6 socket", {timeout, 60, fun ipv4_to_ipv6_socket/0}},
        {"stateless answers", fun stateless/0},
        {"bound listener", fun bound/0}
    ].

echo(ServerOpts, Dst) ->
    with_server(ServerOpts, fun(Port) ->
        {ok, Conn} = quic:connect(
            Dst,
            Port,
            #{alpn => [<<"echo">>], verify => false},
            self()
        ),
        receive
            {quic, Conn, {connected, _}} -> ok
        after 5000 -> error(not_connected)
        end,
        %% Enough to go out in segmented batches.
        Data = crypto:strong_rand_bytes(300000),
        {ok, Id} = quic:open_stream(Conn),
        ok = quic:send_data(Conn, Id, Data, true),
        ?assert(Data =:= collect(Conn, Id, [])),
        quic:close(Conn)
    end).

ipv4_to_ipv6_socket() ->
    with_socket([inet6], fun(State, Port) ->
        {ok, C} = gen_udp:open(0, [binary, {active, false}]),
        ok = gen_udp:send(C, ?SECOND, Port, <<"hello">>),
        {ok, {IP, CPort}, Source, [<<"hello">>]} = quic_socket:recv_from(State, 1000),
        ?assertMatch({0, 0, 0, 0, 0, 16#ffff, _, _}, IP),
        {ok, _} = quic_socket:send_immediate(
            quic_socket:set_source(State, Source), IP, CPort, <<"answer">>
        ),
        ?assertMatch({ok, {?SECOND, Port, <<"answer">>}}, gen_udp:recv(C, 0, 1000)),
        gen_udp:close(C)
    end).

%% Version Negotiation comes from the listener, not from a connection.
stateless() ->
    with_server(#{}, fun(Port) ->
        {ok, C} = gen_udp:open(0, [binary, {active, false}]),
        Probe = <<16#c0, 16#1a2a3a4a:32, 8, 1:64, 8, 2:64, 0:(1200 * 8)>>,
        [
            begin
                ok = gen_udp:send(C, Dst, Port, Probe),
                ?assertMatch({ok, {Dst, Port, _}}, gen_udp:recv(C, 0, 1000))
            end
         || Dst <- [{127, 0, 0, 1}, ?SECOND, {127, 0, 0, 3}]
        ],
        gen_udp:close(C)
    end).

%% A bound socket has one address to answer from and carries no source.
bound() ->
    with_socket([{ip, ?SECOND}], fun(State, Port) ->
        {ok, C} = gen_udp:open(0, [binary, {active, false}]),
        ok = gen_udp:send(C, ?SECOND, Port, <<"hello">>),
        ?assertMatch({ok, _, [], [<<"hello">>]}, quic_socket:recv_from(State, 1000)),
        gen_udp:close(C)
    end).

%% An IPv6 multicast address cannot be a source, and a link-local one
%% needs its interface.
source_test_() ->
    Ctrl = fun(IP) ->
        [#{level => ipv6, type => pktinfo, data => <<(ip6(IP))/binary, 7:32/native>>}]
    end,
    Index = fun(IP) ->
        [#{data := <<_:16/binary, I:32/native>>}] = quic_socket:extract_source(Ctrl(IP)),
        I
    end,
    [
        ?_assertEqual([], quic_socket:extract_source([])),
        ?_assertEqual([], quic_socket:extract_source(Ctrl("ff02::1"))),
        ?_assertEqual(7, Index("fe80::1")),
        ?_assertEqual(0, Index("2001:db8::1"))
    ].

%% Linux reports a broadcast from an IPv4 host to an IPv6 socket under both
%% families. Only the IPv4 message has an address to answer from.
broadcast_to_an_ipv6_socket_test() ->
    Mapped = #{
        level => ipv6, type => pktinfo, data => <<0:80, 16#ffff:16, 10, 99, 0, 255, 3:32/native>>
    },
    IPv4 = #{level => ip, type => pktinfo, data => <<3:32/native, 10, 99, 0, 1, 10, 99, 0, 255>>},
    Expected = [#{level => ip, type => pktinfo, data => <<0:32, 10, 99, 0, 1, 0:32>>}],
    ?assertEqual(Expected, quic_socket:extract_source([Mapped, IPv4])),
    ?assertEqual(Expected, quic_socket:extract_source([IPv4, Mapped])).

ip6(String) ->
    {ok, IP} = inet:parse_ipv6_address(String),
    <<<<W:16>> || W <- tuple_to_list(IP)>>.

with_socket(Extra, Fun) ->
    {ok, State} = quic_socket:open(0, #{extra_socket_opts => Extra}),
    try
        {ok, {_, Port}} = quic_socket:sockname(State),
        Fun(State, Port)
    after
        quic_socket:close(State)
    end.

with_server(Opts, Fun) ->
    {ok, #{name := Name, port := Port}} =
        quic_test_echo_server:start(Opts#{socket_backend => socket}),
    try
        Fun(Port)
    after
        quic_test_echo_server:stop(#{name => Name})
    end.

collect(Conn, Id, Acc) ->
    receive
        {quic, Conn, {stream_data, Id, Data, true}} -> iolist_to_binary([Acc, Data]);
        {quic, Conn, {stream_data, Id, Data, false}} -> collect(Conn, Id, [Acc, Data])
    after 10000 -> error({incomplete, iolist_size(Acc)})
    end.
