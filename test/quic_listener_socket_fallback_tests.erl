%%% -*- erlang -*-
%%%
%%% `socket_backend => socket' where the host has only `gen_udp' (macOS,
%%% FreeBSD), and a kernel that refuses to tell the local address.

-module(quic_listener_socket_fallback_tests).

-include_lib("eunit/include/eunit.hrl").

-export([log/2]).

-define(LOCALHOST, {127, 0, 0, 1}).

%% The listener serves on a gen_udp socket and says so once.
socket_backend_without_the_socket_module_test_() ->
    {timeout, 60, fun() ->
        meck:new(quic_socket, [passthrough]),
        meck:expect(quic_socket, open, fun(Port, Opts) ->
            quic_socket:open_genudp_backend(Port, Opts, #{batching_enabled => true, max_batch => 64})
        end),
        with_log(fun() ->
            {ok, #{name := Name, port := Port}} =
                quic_test_echo_server:start(#{socket_backend => socket, pool_size => 1}),
            try
                ?assertEqual(<<"hello">>, echo(Port, <<"hello">>)),
                ?assertEqual([gen_udp], logged(socket_backend_unavailable, using))
            after
                quic_test_echo_server:stop(#{name => Name}),
                meck:unload(quic_socket)
            end
        end)
    end}.

%% The real thing: it goes through the fallback only off Linux.
socket_backend_serves_on_every_host_test_() ->
    {timeout, 60, fun() ->
        {ok, #{name := Name, port := Port}} =
            quic_test_echo_server:start(#{socket_backend => socket}),
        try
            ?assertEqual(<<"hello">>, echo(Port, <<"hello">>))
        after
            quic_test_echo_server:stop(#{name => Name})
        end
    end}.

%% A closed socket stands for a kernel that refuses the option.
a_refused_local_address_option_is_logged_test() ->
    {ok, Socket} = socket:open(inet, dgram, udp),
    ok = socket:close(Socket),
    with_log(fun() ->
        ?assertEqual(ok, quic_socket:maybe_enable_pktinfo(Socket, inet, any)),
        ?assertEqual([closed], logged(local_address_unavailable, reason)),
        %% Bound to one address, there is nothing to ask for.
        ?assertEqual(ok, quic_socket:maybe_enable_pktinfo(Socket, inet, ?LOCALHOST)),
        ?assertEqual([], logged(local_address_unavailable, reason))
    end).

echo(Port, Data) ->
    {ok, Conn} = quic:connect(
        ?LOCALHOST, Port, #{alpn => [<<"echo">>], verify => false}, self()
    ),
    receive
        {quic, Conn, {connected, _}} -> ok
    after 5000 -> error(not_connected)
    end,
    {ok, Id} = quic:open_stream(Conn),
    ok = quic:send_data(Conn, Id, Data, true),
    Echoed = collect(Conn, Id, []),
    quic:close(Conn),
    Echoed.

collect(Conn, Id, Acc) ->
    receive
        {quic, Conn, {stream_data, Id, Data, true}} -> iolist_to_binary([Acc, Data]);
        {quic, Conn, {stream_data, Id, Data, false}} -> collect(Conn, Id, [Acc, Data])
    after 5000 -> error(no_echo)
    end.

with_log(Fun) ->
    ok = logger:add_handler(?MODULE, ?MODULE, #{config => self(), level => warning}),
    try
        Fun()
    after
        logger:remove_handler(?MODULE)
    end.

log(#{msg := {report, #{what := What} = Report}}, #{config := Pid}) ->
    Pid ! {logged, What, Report};
log(_Event, _Config) ->
    ok.

logged(What, Key) ->
    receive
        {logged, What, #{Key := Value}} -> [Value | logged(What, Key)]
    after 0 -> []
    end.
