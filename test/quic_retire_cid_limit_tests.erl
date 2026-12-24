%%% -*- erlang -*-
%%%
%%% RFC 9000 Section 5.1.2: retirements whose RETIRE_CONNECTION_ID the
%%% peer has not acknowledged are bounded by twice our
%%% active_connection_id_limit, past which the connection closes with
%%% CONNECTION_ID_LIMIT_ERROR. A retired entry leaves the pool once its
%%% RETIRE_CONNECTION_ID is acknowledged.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_retire_cid_limit_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").

%% Each NEW_CONNECTION_ID retires the one before it; none is acknowledged.
unacknowledged_rotations_close_test() ->
    S = rotate(state(), 1, 5, fun(S) -> S end),
    ?assertMatch(
        {transport, ?QUIC_CONNECTION_ID_LIMIT_ERROR, _},
        quic_connection_test_support:close_reason(S)
    ).

%% Below the bound the connection stays open.
four_unacknowledged_rotations_stay_open_test() ->
    S = rotate(state(), 1, 4, fun(S) -> S end),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S)),
    ?assertEqual(4, retired(S)).

%% The peer acknowledging each RETIRE_CONNECTION_ID keeps room for more.
acknowledged_rotations_stay_open_test() ->
    S = rotate(state(), 1, 20, fun ack_retirements/1),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S)),
    ?assertEqual(0, retired(S)).

%% An ACK frame for the packet that carried the RETIRE_CONNECTION_ID.
ack_frame_prunes_test() ->
    S0 = new_cid(1, 1, <<1:64>>, state()),
    ?assertEqual(1, retired(S0)),
    Now = erlang:monotonic_time(millisecond),
    L = quic_loss:on_packet_sent(
        app,
        quic_loss:on_handshake_confirmed(quic_loss:new()),
        0,
        100,
        true,
        retire_frames(S0),
        Now
    ),
    S1 = quic_connection_test_support:state_set(
        quic_connection_test_support:state_set(
            quic_connection_test_support:state_set(
                quic_connection_test_support:state_with_pn_app(S0, 0), loss_state, L
            ),
            cc_state,
            quic_cc:new(#{})
        ),
        app_next_pn,
        1
    ),
    S2 = quic_connection:process_frame(app, {ack, [{0, 0}], 0, undefined}, S1),
    ?assertEqual(0, retired(S2)).

%% A late acknowledgement prunes too (RFC 9000 Section 13.3).
late_acknowledgement_prunes_test() ->
    S0 = rotate(state(), 1, 3, fun(S) -> S end),
    Frames = retire_frames(S0),
    S1 = quic_connection:prune_retired_peer_cids([], [Frames], S0),
    ?assertEqual(0, retired(S1)).

%% A frame retired on arrival and sent again is retired once.
repeated_retire_on_arrival_retires_once_test() ->
    S1 = new_cid(3, 3, <<3:64>>, state()),
    S2 = new_cid(1, 0, <<1:64>>, S1),
    S3 = new_cid(1, 0, <<1:64>>, S2),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S3)),
    ?assertEqual([0, 1], lists:sort([Seq || {retire_connection_id, Seq} <- retire_frames(S3)])).

%% The peer replaces each CID a dropped path retires and acknowledges no
%% RETIRE_CONNECTION_ID: paths stop getting a CID of their own.
unacknowledged_path_retirements_are_bounded_test() ->
    {S, Bound} = path_cycles(state(), 20, fun(S) -> S end),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S)),
    ?assertEqual(4, Bound),
    ?assertEqual(4, retired(S)),
    ?assertEqual(false, quic_connection:has_unused_cid(S)),
    ?assertEqual(true, quic_connection:has_unused_cid(ack_retirements(S))).

%% A peer that acknowledges them gets a CID for every path.
acknowledged_path_retirements_keep_binding_test() ->
    {S, Bound} = path_cycles(state(), 20, fun ack_retirements/1),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S)),
    ?assertEqual(20, Bound),
    ?assertEqual(0, retired(S)).

%%====================================================================
%% Helpers
%%====================================================================

state() ->
    quic_connection_test_support:state_for_cid_limit(2).

rotate(S, _Seq, 0, _Between) ->
    S;
rotate(S, Seq, N, Between) ->
    rotate(Between(new_cid(Seq, Seq, <<Seq:64>>, S)), Seq + 1, N - 1, Between).

%% Each cycle the peer fills its CID allowance, a path takes a CID and is
%% dropped. Returns how many paths got one.
path_cycles(S, N, Between) ->
    lists:foldl(
        fun(I, {S0, Bound}) ->
            S1 =
                case active(S0) < 2 of
                    true -> new_cid(I, 0, <<I:64>>, S0);
                    false -> S0
                end,
            case quic_connection:bind_path_cid({{127, 0, 0, 1}, 5000 + I}, S1) of
                {ok, S2, DCID, _Seq} ->
                    {Between(quic_connection:retire_path_cid(DCID, S2)), Bound + 1};
                none ->
                    {Between(S1), Bound}
            end
        end,
        {S, 0},
        lists:seq(1, N)
    ).

new_cid(Seq, RetirePrior, CID, S) ->
    quic_connection:process_frame(
        app, {new_connection_id, Seq, RetirePrior, CID, <<Seq:128>>}, S
    ).

retire_frames(S) ->
    [F || {retire_connection_id, _} = F <- quic_connection_test_support:pending_frames(S)].

%% What the ACK tail does for packets carrying these frames.
ack_retirements(S) ->
    quic_connection:prune_retired_peer_cids([#sent_packet{frames = retire_frames(S)}], [], S).

retired(S) ->
    length([E || #cid_entry{status = retired} = E <- quic_connection_test_support:peer_cids(S)]).

active(S) ->
    length([E || #cid_entry{status = active} = E <- quic_connection_test_support:peer_cids(S)]).
