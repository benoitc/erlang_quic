%%% -*- erlang -*-
%%%
%%% The `datagram_filter' listener option: a function that sees each
%%% datagram, with its source address, before the listener routes it. It
%%% can drop the datagram or return it with another payload and source
%%% address, which is what a server behind a UDP load balancer that
%%% prepends a PROXY protocol header needs.
%%%
%%% The tests send datagrams with a four byte prefix: "LB" and the port of
%%% the client the load balancer forwards for.

-module(quic_listener_datagram_filter_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(LOOPBACK, {127, 0, 0, 1}).

%%====================================================================
%% End to end, on both socket backends
%%====================================================================

strips_a_prefix_test_() ->
    per_backend(fun strips_a_prefix/1).

strips_a_prefix(Backend) ->
    with_server(Backend, #{datagram_filter => fun strip/2}, fun(Name, Lb, LbPort, Client) ->
        ok = send_prefixed(Lb, LbPort, Client, client_initial()),
        [Conn] = wait_connections(Name, 1),
        %% The source address is the sender's: replies keep going there.
        ?assertEqual({ok, {?LOOPBACK, sock_port(Lb)}}, quic:peername(Conn))
    end).

rewrites_the_source_address_test_() ->
    per_backend(fun rewrites_the_source_address/1).

rewrites_the_source_address(Backend) ->
    with_server(Backend, #{datagram_filter => fun unproxy/2}, fun(Name, Lb, LbPort, Client) ->
        ok = send_prefixed(Lb, LbPort, Client, client_initial()),
        [Conn] = wait_connections(Name, 1),
        ?assertEqual({ok, {?LOOPBACK, sock_port(Client)}}, quic:peername(Conn))
    end).

%% A Retry is the listener's first reply, and goes to the rewritten address.
replies_go_to_the_rewritten_address_test_() ->
    per_backend(fun replies_go_to_the_rewritten_address/1).

replies_go_to_the_rewritten_address(Backend) ->
    Opts = #{datagram_filter => fun unproxy/2, address_validation => always},
    with_server(Backend, Opts, fun(_Name, Lb, LbPort, Client) ->
        Initial = client_initial(),
        ok = send_prefixed(Lb, LbPort, Client, Initial),
        ?assertEqual(retry, await_retry(Client, scid(Initial))),
        ?assertEqual(none, await_retry(Lb, scid(Initial)))
    end).

drops_a_datagram_test_() ->
    per_backend(fun drops_a_datagram/1).

drops_a_datagram(Backend) ->
    with_server(Backend, #{datagram_filter => fun strip/2}, fun(Name, Lb, LbPort, Client) ->
        Initial = client_initial(),
        %% No prefix: `strip/2' drops it.
        ok = gen_udp:send(Lb, ?LOOPBACK, LbPort, Initial),
        ?assertEqual([], wait_connections(Name, 1, 10)),
        ok = send_prefixed(Lb, LbPort, Client, Initial),
        ?assertMatch([_], wait_connections(Name, 1))
    end).

%% A filter that raises or returns something else costs the datagram, not
%% the listener.
a_failing_filter_costs_only_the_datagram_test_() ->
    per_backend(fun a_failing_filter_costs_only_the_datagram/1).

a_failing_filter_costs_only_the_datagram(Backend) ->
    Filter = fun
        (_Source, <<"boom", _/binary>>) -> error(boom);
        (_Source, <<"exit", _/binary>>) -> exit(boom);
        (_Source, <<"throw", _/binary>>) -> throw(boom);
        (_Source, <<"junk", _/binary>>) -> junk;
        (_Source, <<"nodatagram", _/binary>>) -> {ok, not_a_binary};
        (_Source, <<"nosource", _/binary>>) -> {ok, <<"x">>, not_a_source};
        (_Source, <<"noport", _/binary>>) -> {ok, <<"x">>, {?LOOPBACK, 70000}};
        (Source, Datagram) -> strip(Source, Datagram)
    end,
    with_server(Backend, #{datagram_filter => Filter}, fun(Name, Lb, LbPort, Client) ->
        Listener = listener(Name),
        [
            ok = gen_udp:send(Lb, ?LOOPBACK, LbPort, <<Bad/binary, 0:64>>)
         || Bad <- [
                <<"boom">>,
                <<"exit">>,
                <<"throw">>,
                <<"junk">>,
                <<"nodatagram">>,
                <<"nosource">>,
                <<"noport">>
            ]
        ],
        ?assertEqual([], wait_connections(Name, 1, 10)),
        ok = send_prefixed(Lb, LbPort, Client, client_initial()),
        ?assertMatch([_], wait_connections(Name, 1)),
        ?assert(is_process_alive(Listener)),
        ?assertEqual(Listener, listener(Name))
    end).

%% The filter sees the source address of each datagram.
the_filter_gets_the_source_address_test_() ->
    per_backend(fun the_filter_gets_the_source_address/1).

the_filter_gets_the_source_address(Backend) ->
    Test = self(),
    Filter = fun(Source, Datagram) ->
        Test ! {filter_saw, Source, Datagram},
        drop
    end,
    with_server(Backend, #{datagram_filter => Filter}, fun(_Name, Lb, LbPort, _Client) ->
        ok = gen_udp:send(Lb, ?LOOPBACK, LbPort, <<"hello">>),
        receive
            {filter_saw, Source, Datagram} ->
                ?assertEqual({?LOOPBACK, sock_port(Lb)}, Source),
                ?assertEqual(<<"hello">>, Datagram)
        after 5000 -> error(filter_not_called)
        end
    end).

%% A packet to a preferred address (RFC 9000 Section 9.6) goes through the
%% filter too, and reaches its connection with what the filter returned.
preferred_address_datagrams_are_filtered_test_() ->
    {timeout, 30, fun preferred_address_datagrams_are_filtered/0}.

preferred_address_datagrams_are_filtered() ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    {ok, Probe} = gen_udp:open(0, [binary, {ip, ?LOOPBACK}]),
    PreferredPort = sock_port(Probe),
    ok = gen_udp:close(Probe),
    {ok, Listener} = quic_listener:start(0, #{
        cert => Cert,
        key => Key,
        alpn => [<<"echo">>],
        extra_socket_opts => [{ip, ?LOOPBACK}],
        preferred_ipv4 => {?LOOPBACK, PreferredPort},
        datagram_filter => fun unproxy/2
    }),
    {ok, Lb} = gen_udp:open(0, [binary, {active, false}]),
    {ok, Client} = gen_udp:open(0, [binary, {active, false}]),
    DCID = <<"preferred">>,
    DCIDLen = 8,
    <<CID:DCIDLen/binary, _/binary>> = DCID,
    try
        ok = quic_listener:register_cid(Listener, CID, self()),
        _ = sys:get_state(Listener),
        ShortHeader = <<0:1, 1:1, 0:6, CID/binary, "payload">>,
        ok = send_prefixed(Lb, PreferredPort, Client, ShortHeader),
        receive
            {quic_packet, Packet, Source, Socket} ->
                ?assertEqual(ShortHeader, Packet),
                ?assertEqual({?LOOPBACK, sock_port(Client)}, Source),
                ?assert(is_port(Socket))
        after 5000 -> error(no_packet)
        end
    after
        gen_udp:close(Lb),
        gen_udp:close(Client),
        quic_listener:stop(Listener)
    end.

%%====================================================================
%% Options
%%====================================================================

filter_must_be_a_fun_of_two_arguments_test() ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Base = #{cert => Cert, key => Key, alpn => [<<"echo">>]},
    ?assertEqual(
        {error, {invalid_datagram_filter, banana}},
        quic:start_server(quic_filter_opt_a, 0, Base#{datagram_filter => banana})
    ),
    One = fun(_) -> drop end,
    ?assertEqual(
        {error, {invalid_datagram_filter, One}},
        quic:start_server(quic_filter_opt_b, 0, Base#{datagram_filter => One})
    ),
    {ok, _} = quic:start_server(quic_filter_opt_c, 0, Base#{datagram_filter => undefined}),
    ok = quic:stop_server(quic_filter_opt_c).

%%====================================================================
%% filter_datagrams/3
%%====================================================================

filter_datagrams_keeps_order_and_groups_by_source_test() ->
    A = {{10, 0, 0, 1}, 1111},
    B = {{10, 0, 0, 2}, 2222},
    Filter = fun
        (_, <<"drop", _/binary>>) -> drop;
        (_, <<"b", _/binary>> = D) -> {ok, D, B};
        (_, D) -> {ok, <<"f-", D/binary>>}
    end,
    Packets = [<<"a1">>, <<"drop1">>, <<"a2">>, <<"b1">>, <<"b2">>, <<"a3">>],
    ?assertEqual(
        [{A, [<<"f-a1">>, <<"f-a2">>]}, {B, [<<"b1">>, <<"b2">>]}, {A, [<<"f-a3">>]}],
        quic_listener:filter_datagrams(Filter, A, Packets)
    ),
    ?assertEqual([], quic_listener:filter_datagrams(fun(_, _) -> drop end, A, Packets)),
    ?assertEqual([], quic_listener:filter_datagrams(Filter, A, [])).

filter_sweep_filters_each_item_test() ->
    A = {{10, 0, 0, 1}, 1111},
    B = {{10, 0, 0, 2}, 2222},
    Filter = fun
        (B0, D) when B0 =:= B -> {ok, D, A};
        (_, D) -> {ok, D}
    end,
    Items = [{A, [<<"a1">>]}, {B, [<<"b1">>, <<"b2">>]}, {A, [<<"a2">>]}],
    ?assertEqual(
        [{A, [<<"a1">>]}, {A, [<<"b1">>, <<"b2">>]}, {A, [<<"a2">>]}],
        quic_listener:filter_sweep(Filter, Items)
    ).

filter_sweep_without_a_filter_is_the_identity_test() ->
    Items = [{{{10, 0, 0, 1}, 1111}, [<<"a1">>, <<"a2">>]}],
    ?assertEqual(Items, quic_listener:filter_sweep(undefined, Items)).

%% Past the soft bound the socket backend's receiver keeps only datagrams
%% for a known connection. With a filter it cannot tell which those are,
%% so the listener starts it without the routing table and it forwards.
receiver_keeps_every_datagram_below_the_hard_bound_when_filtering_test() ->
    Busy = spawn(fun() ->
        receive
            stop -> ok
        end
    end),
    [Busy ! filler || _ <- lists:seq(1, 1100)],
    Unknown = <<0:1, 1:1, 0:6, "unknown1", "payload">>,
    Conns = ets:new(conns, [set]),
    try
        Len = fun() -> element(2, erlang:process_info(Busy, message_queue_len)) end,
        quic_listener:forward_to_listener(Busy, ?LOOPBACK, 1, [], [Unknown], Conns, 8, 16),
        ?assertEqual(1100, Len()),
        quic_listener:forward_to_listener(Busy, ?LOOPBACK, 1, [], [Unknown], undefined, 8, 16),
        ?assertEqual(1101, Len())
    after
        Busy ! stop,
        ets:delete(Conns)
    end.

%%====================================================================
%% Filters
%%====================================================================

%% Remove the prefix, keep the source address.
strip(_Source, <<"LB", _Port:16, Datagram/binary>>) -> {ok, Datagram};
strip(_Source, _Datagram) -> drop.

%% Remove the prefix, and make the client it names the source address.
unproxy(_Source, <<"LB", Port:16, Datagram/binary>>) -> {ok, Datagram, {?LOOPBACK, Port}};
unproxy(_Source, _Datagram) -> drop.

%%====================================================================
%% Helpers
%%====================================================================

per_backend(Test) ->
    [
        {atom_to_list(Backend), {timeout, 30, fun() -> Test(Backend) end}}
     || Backend <- backends()
    ].

%% A listener on the socket backend needs Linux.
backends() ->
    case os:type() of
        {unix, linux} -> [gen_udp, socket];
        _ -> [gen_udp]
    end.

with_server(Backend, Extra, Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = list_to_atom(
        "quic_datagram_filter_" ++ integer_to_list(erlang:unique_integer([positive]))
    ),
    Opts = maps:merge(
        #{cert => Cert, key => Key, alpn => [<<"echo">>], socket_backend => Backend}, Extra
    ),
    {ok, _} = quic:start_server(Name, 0, Opts),
    {ok, Port} = quic:get_server_port(Name),
    {ok, Lb} = gen_udp:open(0, [binary, {active, false}, {ip, ?LOOPBACK}]),
    {ok, Client} = gen_udp:open(0, [binary, {active, false}, {ip, ?LOOPBACK}]),
    try
        Fun(Name, Lb, Port, Client)
    after
        gen_udp:close(Lb),
        gen_udp:close(Client),
        quic:stop_server(Name)
    end.

listener(Name) ->
    {ok, #{pid := Sup}} = quic_server_registry:lookup(Name),
    [Listener] = quic_listener_sup:get_listeners(Sup),
    Listener.

sock_port(Sock) ->
    {ok, Port} = inet:port(Sock),
    Port.

%% What a load balancer sends: the prefix, then the client's datagram.
send_prefixed(Lb, ServerPort, Client, Datagram) ->
    gen_udp:send(
        Lb, ?LOOPBACK, ServerPort, <<"LB", (sock_port(Client)):16, Datagram/binary>>
    ).

%% A Retry for the client with this SCID within a second, or none.
await_retry(Sock, SCID) ->
    case gen_udp:recv(Sock, 0, 1000) of
        {ok, {_, _, <<1:1, 1:1, 3:2, _:4, ?QUIC_VERSION_1:32, DL, SCID:DL/binary, _/binary>>}} ->
            retry;
        {ok, _} ->
            await_retry(Sock, SCID);
        {error, timeout} ->
            none
    end.

scid(<<_, _:32, DL, _:DL/binary, SL, SCID:SL/binary, _/binary>>) ->
    SCID.

wait_connections(Name, N) ->
    wait_connections(Name, N, 100).

wait_connections(Name, _N, 0) ->
    {ok, Conns} = quic:get_server_connections(Name),
    lists:usort(Conns);
wait_connections(Name, N, Tries) ->
    {ok, Listed} = quic:get_server_connections(Name),
    case lists:usort(Listed) of
        Conns when length(Conns) =:= N ->
            Conns;
        _ ->
            timer:sleep(20),
            wait_connections(Name, N, Tries - 1)
    end.

%% The first Initial of a real client, captured without sending it.
client_initial() ->
    Self = self(),
    Tag = make_ref(),
    Adapter = #{
        send_fun => fun(_IP, _Port, Pkt) ->
            Self ! {Tag, iolist_to_binary(Pkt)},
            ok
        end,
        close_fun => fun() -> ok end,
        local => {?LOOPBACK, 0},
        socket_ref => make_ref()
    },
    Opts = #{
        verify => false,
        alpn => [<<"echo">>],
        socket_backend => adapter,
        socket_adapter => Adapter
    },
    %% The adapter captures the Initial, so the port is never used.
    {ok, Conn} = quic:connect(<<"127.0.0.1">>, 4433, Opts, self()),
    Initial =
        receive
            {Tag, Datagram} -> Datagram
        after 5000 -> error(no_client_initial)
        end,
    quic:close(Conn, normal),
    Initial.
