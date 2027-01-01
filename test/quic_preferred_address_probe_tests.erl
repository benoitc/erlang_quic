%%% -*- erlang -*-
%%%
%%% A client probes the server's preferred address once the handshake is
%%% confirmed (RFC 9000 §9.6.1), in the family of its current path, and
%%% sends an unanswered PATH_CHALLENGE again (§8.2.1).

-module(quic_preferred_address_probe_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(PA_ADDR, {{127, 0, 0, 1}, 9}).

no_probe_before_confirmation_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(false),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    ?assertEqual([], quic_connection_test_support:alt_paths(S1)).

probe_on_confirmation_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(true),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    ?assertMatch(
        [#path_state{remote_addr = ?PA_ADDR, status = validating, challenge_count = 1}],
        quic_connection_test_support:alt_paths(S1)
    ),
    ?assertEqual(S1, quic_connection:maybe_probe_preferred_address(S1)).

probe_uses_current_family_test() ->
    PA = #preferred_address{
        ipv4_addr = {10, 0, 0, 1},
        ipv4_port = 443,
        ipv6_addr = {16#fd00, 0, 0, 0, 0, 0, 0, 1},
        ipv6_port = 443
    },
    ?assertEqual(
        {{10, 0, 0, 1}, 443}, quic_connection:select_preferred_addr(PA, {{10, 0, 0, 2}, 4433})
    ),
    ?assertEqual(
        {{16#fd00, 0, 0, 0, 0, 0, 0, 1}, 443},
        quic_connection:select_preferred_addr(PA, {{16#fd00, 0, 0, 0, 0, 0, 0, 2}, 4433})
    ),
    ?assertEqual(
        undefined,
        quic_connection:select_preferred_addr(
            PA#preferred_address{ipv4_addr = undefined}, {{10, 0, 0, 2}, 4433}
        )
    ).

unanswered_probe_is_resent_then_abandoned_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(true),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    S2 = timeout(S1),
    ?assertMatch(
        [#path_state{challenge_count = 2}], quic_connection_test_support:alt_paths(S2)
    ),
    S3 = timeout(timeout(S2)),
    ?assertEqual([], quic_connection_test_support:alt_paths(S3)).

stale_probe_timeout_is_ignored_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(true),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    ?assertEqual(S1, quic_connection:handle_path_probe_timeout(?PA_ADDR, <<"stale!!!">>, S1)).

timeout(State) ->
    [#path_state{remote_addr = Addr, challenge_data = Data}] =
        quic_connection_test_support:alt_paths(State),
    ok =
        receive
            {path_probe_timeout, Addr, Data} -> ok
        after 5000 -> no_probe_timer
        end,
    quic_connection:handle_path_probe_timeout(Addr, Data, State).

response_on_probed_path_uses_its_cid_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(true),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    [#path_state{dcid = PathDCID}] = quic_connection_test_support:alt_paths(S1),
    ?assertEqual(<<"pref-cid">>, PathDCID),
    {#path_state{dcid = PathDCID}, _} = quic_connection:other_server_path(?PA_ADDR, undefined, S1),
    %% Another address of the server takes an ID of its own, and keeps it. With
    %% none to give it is not answered (Section 9.5).
    Third = {{127, 0, 0, 3}, 9},
    ?assertEqual(none, quic_connection:other_server_path(Third, undefined, S1)),
    ?assertEqual(S1, quic_connection:send_path_response_to_addr(Third, [<<1:64>>], S1)),
    #state{cid_pool_state = Pool} = S1,
    S2 = quic_connection:process_frame(
        app,
        {new_connection_id, 2, 0, <<"server-2">>, <<2:128>>},
        S1#state{cid_pool_state = Pool#cid_pool_state{local_active_limit = 3}}
    ),
    {#path_state{dcid = <<"server-2">>}, S3} =
        quic_connection:other_server_path(Third, undefined, S2),
    ?assertMatch(
        {#path_state{dcid = <<"server-2">>}, _},
        quic_connection:other_server_path(Third, undefined, S3)
    ).

%% quic:migrate/1 takes another local port. The probe of the preferred address
%% ends with the port it was sent from, and so does its ID: a new one starts
%% from the new port, under an ID that was not used yet (Sections 9.5 and
%% 9.6.3).
migration_probes_again_under_another_id_test() ->
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Sock),
    #state{mig = Mig, cid_pool_state = Pool} =
        S0 = quic_connection_test_support:client_with_preferred_address(true),
    PA = (Mig#mig.preferred_address)#preferred_address{ipv4_port = Port},
    S1 = lists:foldl(
        fun(N, S) ->
            Frame = {new_connection_id, N, 0, <<"server-", ($0 + N)>>, <<N:128>>},
            quic_connection:process_frame(app, Frame, S)
        end,
        S0#state{
            mig = Mig#mig{preferred_address = PA},
            cid_pool_state = Pool#cid_pool_state{local_active_limit = 5}
        },
        [2, 3, 4]
    ),
    S2 = quic_connection:maybe_probe_preferred_address(S1),
    [#path_state{dcid = Before, challenge_data = Data}] =
        quic_connection_test_support:alt_paths(S2),
    {keep_state, S3, [{reply, _, ok}]} = quic_connection:connected(
        {call, {self(), make_ref()}}, migrate, S2
    ),
    _ = quic_connection:handle_path_probe_timeout({{127, 0, 0, 1}, Port}, Data, S3),
    Sent = lists:usort([{P, CID} || {P, <<_, CID:8/binary, _/binary>>} <- received(Sock)]),
    ok = gen_udp:close(Sock),
    ?assertMatch([{_, Before}], [E || {_, CID} = E <- Sent, CID =:= Before]),
    ?assertMatch([_, _], Sent),
    ?assertEqual(2, length(lists:ukeysort(2, Sent))),
    ?assertNot(quic_cid:usable(S3#state.cid_pool_state, Before)).

%% A client that dialed the preferred address itself has nothing to probe: its
%% one challenge from the new port is sent again when it is lost.
migration_to_the_preferred_address_in_use_has_one_probe_test() ->
    #state{cid_pool_state = Pool} =
        S0 = quic_connection_test_support:client_with_preferred_address(true),
    S1 = S0#state{
        remote_addr = ?PA_ADDR,
        server_addrs = #{?PA_ADDR => []},
        cid_pool_state = Pool#cid_pool_state{local_active_limit = 4}
    },
    ?assertEqual(S1, quic_connection:maybe_probe_preferred_address(S1)),
    S2 = quic_connection:process_frame(
        app, {new_connection_id, 2, 0, <<"server-2">>, <<2:128>>}, S1
    ),
    {keep_state, S3, [{reply, _, ok}]} = quic_connection:connected(
        {call, {self(), make_ref()}}, migrate, S2
    ),
    ?assertMatch(
        [#path_state{remote_addr = ?PA_ADDR, challenge_count = 1}],
        quic_connection_test_support:alt_paths(S3)
    ),
    ?assertMatch(
        [#path_state{challenge_count = 2}], quic_connection_test_support:alt_paths(timeout(S3))
    ).

%% With no ID left for it, the probe from the new port waits for the server to
%% give one. An address that did not answer is not probed again.
the_probe_after_a_migration_waits_for_an_id_test() ->
    #state{cid_pool_state = Pool} =
        S0 = quic_connection_test_support:client_with_preferred_address(true),
    Give = fun(N, S) ->
        CID = <<"server-", ($0 + N)>>,
        quic_connection:process_frame(app, {new_connection_id, N, 0, CID, <<N:128>>}, S)
    end,
    S1 = Give(2, S0#state{cid_pool_state = Pool#cid_pool_state{local_active_limit = 3}}),
    S2 = quic_connection:maybe_probe_preferred_address(S1),
    {keep_state, S3, [{reply, _, ok}]} = quic_connection:connected(
        {call, {self(), make_ref()}}, migrate, S2
    ),
    Probes = fun(S) ->
        [P || #path_state{remote_addr = ?PA_ADDR} = P <- quic_connection_test_support:alt_paths(S)]
    end,
    ?assertEqual([], Probes(S3)),
    S4 = Give(3, S3),
    ?assertMatch([#path_state{dcid = <<"server-3">>}], Probes(S4)),
    [#path_state{challenge_data = Data} = Probe] = Probes(S4),
    Last = Probe#path_state{challenge_count = 3},
    Mig = S4#state.mig,
    S5 = quic_connection:handle_path_probe_timeout(
        ?PA_ADDR, Data, S4#state{mig = Mig#mig{alt_paths = [Last]}}
    ),
    ?assertEqual({[], []}, {Probes(S5), Probes(Give(4, S5))}).

received(Sock) ->
    case gen_udp:recv(Sock, 0, 300) of
        {ok, {_, Port, Datagram}} -> [{Port, Datagram} | received(Sock)];
        {error, timeout} -> []
    end.

%% What comes from the preferred address before the client has probed it is
%% discarded (Section 9.6).
the_preferred_address_is_known_once_probed_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(true),
    ?assertNot(is_map_key(?PA_ADDR, S0#state.server_addrs)),
    ?assert(is_map_key(S0#state.remote_addr, S0#state.server_addrs)),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    ?assert(is_map_key(?PA_ADDR, S1#state.server_addrs)),
    ?assert(is_map_key(S0#state.remote_addr, S1#state.server_addrs)).

%% After quic:migrate/1 the probed path is the one in use; giving it up
%% would leave the connection nothing to send on.
path_in_use_is_not_abandoned_test() ->
    S0 = quic_connection_test_support:client_with_preferred_address(true),
    S1 = quic_connection:maybe_probe_preferred_address(S0),
    [#path_state{dcid = PathDCID}] = quic_connection_test_support:alt_paths(S1),
    S2 = quic_connection_test_support:state_set(S1, dcid, PathDCID),
    S3 = timeout(timeout(timeout(S2))),
    ?assertMatch(
        [#path_state{status = validating, challenge_count = 4}],
        quic_connection_test_support:alt_paths(S3)
    ).
