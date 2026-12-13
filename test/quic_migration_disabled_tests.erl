%%% -*- erlang -*-
%%%
%%% A peer that sends disable_active_migration (RFC 9000 Section 18.2)
%%% keeps the client on the address it used for the handshake:
%%% quic:migrate/1,2 is refused. Migrating to the server's preferred
%%% address is still allowed.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_migration_disabled_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

migrate_refused_test_() ->
    [
        ?_assertEqual({error, migration_disabled}, migrate(Call, client(true)))
     || Call <- [migrate, {migrate, #{}}]
    ].

%% The same client without the parameter is not refused for it.
migrate_not_refused_without_the_parameter_test_() ->
    [
        ?_assertEqual(ok, migrate(Call, client(false)))
     || Call <- [migrate, {migrate, #{}}]
    ].

transport_parameter_sets_the_flag_test() ->
    #state{cfg = Cfg} = C0 = quic_connection_test_support:state_with_keys(client),
    C = C0#state{dcid = <<"server-c">>, cfg = Cfg#conn_cfg{original_dcid = <<"orig-dci">>}},
    TP = #{original_dcid => <<"orig-dci">>, initial_scid => <<"server-c">>},
    Disabled = quic_connection:apply_peer_transport_params(
        TP#{disable_active_migration => true}, C
    ),
    ?assertEqual(undefined, Disabled#state.close_reason),
    ?assert((Disabled#state.mig)#mig.peer_disable_migration),
    Enabled = quic_connection:apply_peer_transport_params(TP, C),
    ?assertNot((Enabled#state.mig)#mig.peer_disable_migration).

%% The parameter does not cover the preferred address.
preferred_address_still_probed_test() ->
    S = quic_connection:maybe_probe_preferred_address(client(true)),
    ?assertMatch(
        [#path_state{status = validating}], quic_connection_test_support:alt_paths(S)
    ).

migrate(Call, State) ->
    From = {self(), make_ref()},
    {keep_state, _, [{reply, From, Reply}]} =
        quic_connection:connected({call, From}, Call, State),
    Reply.

%% A confirmed client holding the preferred address's CID as a spare,
%% the peer having sent disable_active_migration or not.
client(Disabled) ->
    #state{mig = Mig} = S = quic_connection_test_support:client_with_preferred_address(true),
    S#state{
        owner = self(),
        pmtu_state = quic_pmtu:new(),
        mig = Mig#mig{peer_disable_migration = Disabled}
    }.
