%%% -*- erlang -*-
%%%
%%% A peer with a zero-length CID issues no CIDs to migrate onto, yet it
%%% may still move to a new address (RFC 9000 Section 9.5).

-module(quic_zero_length_cid_migration_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(NEW_ADDR, {{127, 0, 0, 2}, 9}).

zero_length_cid_peer_is_validated_on_new_address_test() ->
    S0 = quic_connection_test_support:server_with_peer_cid(<<>>),
    S1 = quic_connection:maybe_handle_address_change(?NEW_ADDR, 1200, S0),
    ?assertMatch(
        #path_state{remote_addr = ?NEW_ADDR, status = validating, dcid = <<>>},
        quic_connection_test_support:pending_peer_path(S1)
    ).

%% Only a port change keeps the congestion state (RFC 9000 Section 9.4).
zero_length_cid_move_is_a_migration_test() ->
    S0 = quic_connection_test_support:server_with_peer_cid(<<>>),
    S1 = quic_connection:maybe_handle_address_change(?NEW_ADDR, 1200, S0),
    ?assertMatch(
        #path_state{is_nat_rebinding = false},
        quic_connection_test_support:pending_peer_path(S1)
    ).

peer_without_spare_cid_is_not_followed_test() ->
    #state{mig = Mig} = S = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    S0 = S#state{mig = Mig#mig{pass_dcid = <<"own-cid1">>}},
    S1 = quic_connection:maybe_handle_address_change(?NEW_ADDR, 1200, S0),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S1)).
