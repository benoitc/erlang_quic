%%% -*- erlang -*-
%%%
%%% A listener answers packets for connections it does not know with a
%%% limited number of stateless resets per window (RFC 9000 Section
%%% 10.3.3), and answers again in the next one.

-module(quic_stateless_reset_rate_tests).

-include_lib("eunit/include/eunit.hrl").

-define(SECRET, <<"a-32-byte-secret-for-hmac-tests!">>).
-define(FAR, (1 bsl 62)).

allowance_refills_each_window_test() ->
    Ref = quic_listener:new_reset_allowance(),
    ok = atomics:put(Ref, 3, 0),
    Now = erlang:monotonic_time(millisecond),
    Uses = fun(Ms) -> count(Ref, Ms, 2000) end,
    PerWindow = Uses(Now + 1000),
    ?assert(PerWindow > 0 andalso PerWindow < 2000),
    ?assertEqual(0, Uses(Now + 1000)),
    ?assertEqual(PerWindow, Uses(Now + 1100)),
    ?assertEqual(PerWindow, Uses(Now + 9000)).

%% The peers of a restarted server all send at once: a new listener
%% answers thousands of them in one window, but only once.
start_credit_is_spent_once_test() ->
    Ref = quic_listener:new_reset_allowance(),
    Now = erlang:monotonic_time(millisecond),
    First = count(Ref, Now + 1000, 100000),
    ?assert(First >= 30000 andalso First < 40000),
    ?assert(count(Ref, Now + 1100, 100000) =< 500).

count(Ref, Ms, N) ->
    length([ok || _ <- lists:seq(1, N), quic_listener:reset_allowed(Ref, Ms)]).

no_reset_past_the_allowance_test_() ->
    Backends =
        case os:type() of
            {unix, linux} -> [gen_udp, socket];
            _ -> [gen_udp]
        end,
    [{timeout, 30, fun() -> no_reset_past_the_allowance(B) end} || B <- Backends].

no_reset_past_the_allowance(Backend) ->
    with_server(#{socket_backend => Backend}, fun([Listener], Sock, Port) ->
        ?assertEqual(reset, probe(Sock, Port)),
        Resets = allowance(Listener),
        spend(Resets),
        ?assertEqual(none, probe(Sock, Port)),
        refill(Resets),
        ?assertEqual(reset, probe(Sock, Port))
    end).

%% Each listener of a pool has its own allowance.
pool_listeners_have_their_own_allowance_test_() ->
    {timeout, 30, fun() ->
        with_server(#{pool_size => 2}, fun([A, B], _Sock, _Port) ->
            spend(allowance(A)),
            Now = erlang:monotonic_time(millisecond),
            ?assertNot(quic_listener:reset_allowed(allowance(A), Now)),
            ?assert(quic_listener:reset_allowed(allowance(B), Now))
        end)
    end}.

allowance(Listener) ->
    [Resets] = [
        Ref
     || {Refusals, Ref} <- tuple_to_list(sys:get_state(Listener)),
        is_atomics(Refusals),
        is_atomics(Ref)
    ],
    Resets.

is_atomics(E) ->
    try atomics:info(E) of
        #{} -> true
    catch
        error:badarg -> false
    end.

%% A window that does not end, used up.
spend(Ref) ->
    ok = atomics:put(Ref, 1, ?FAR),
    ok = atomics:put(Ref, 2, ?FAR),
    ok = atomics:put(Ref, 3, 0).

refill(Ref) ->
    ok = atomics:put(Ref, 1, -?FAR).

probe(Sock, Port) ->
    CID = crypto:strong_rand_bytes(8),
    <<Token:16/binary, _/binary>> = crypto:mac(hmac, sha256, ?SECRET, CID),
    ok = gen_udp:send(Sock, {127, 0, 0, 1}, Port, <<16#40, CID/binary, 0:(8 * 91)>>),
    case gen_udp:recv(Sock, 0, 500) of
        {ok, {_, _, Reply}} ->
            ?assertEqual(Token, binary:part(Reply, byte_size(Reply), -16)),
            reset;
        {error, timeout} ->
            none
    end.

with_server(Extra, Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Opts = #{cert => Cert, key => Key, alpn => [<<"echo">>], reset_secret => ?SECRET},
    {ok, _} = quic:start_server(?MODULE, 0, maps:merge(Opts, Extra)),
    {ok, Port} = quic:get_server_port(?MODULE),
    {ok, #{pid := Sup}} = quic_server_registry:lookup(?MODULE),
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}]),
    try
        Fun(quic_listener_sup:get_listeners(Sup), Sock, Port)
    after
        gen_udp:close(Sock),
        quic:stop_server(?MODULE)
    end.
