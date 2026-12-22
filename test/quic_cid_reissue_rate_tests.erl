%%% -*- erlang -*-
%%%
%%% RFC 9000 Section 5.1.1: an endpoint SHOULD supply a new connection
%%% ID when the peer retires one; it does not say how soon. A peer that
%%% retires each replacement as soon as it is issued must not get a new
%%% one for every frame.

-module(quic_cid_reissue_rate_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").

-define(PEER_LIMIT, 8).

%% 500 frames in sequence from the newest CID on: each names the
%% replacement the frame before it would have drawn.
retiring_each_replacement_is_bounded_test() ->
    S0 = full(),
    First = quic_connection_test_support:next_local_cid_seq(S0),
    S1 = retire_from(First - 1, 500, S0),
    Issued = quic_connection_test_support:next_local_cid_seq(S1) - First,
    cancel(S1),
    ?assert(Issued =< 4 * ?PEER_LIMIT),
    ?assertMatch(
        {transport, ?QUIC_PROTOCOL_VIOLATION, _},
        quic_connection_test_support:close_reason(S1)
    ).

%% A peer that retires every CID it holds, twice, and then one more for a
%% migration, gets each replacement at once.
full_rotations_are_replaced_at_once_test() ->
    S0 = full(),
    S1 = retire_all(S0),
    ?assertEqual(?PEER_LIMIT, active(S1)),
    S2 = retire_all(S1),
    ?assertEqual(?PEER_LIMIT, active(S2)),
    S3 = retire_from(quic_connection_test_support:next_local_cid_seq(S2) - 1, 1, S2),
    cancel(S3),
    ?assertEqual(?PEER_LIMIT, active(S3)),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S3)).

%% What the limit held back goes out when the interval ends, and the
%% timer stops once nothing is owed.
held_back_replacements_are_issued_later_test() ->
    S0 = full(),
    S1 = lists:foldl(fun(_, S) -> retire_all(S) end, S0, lists:seq(1, 5)),
    ?assertEqual(0, active(S1)),
    S2 = fire(S1),
    ?assertEqual(?PEER_LIMIT, active(S2)),
    S3 = fire(S2),
    ?assertEqual(?PEER_LIMIT, active(S3)),
    ?assertEqual(undefined, quic_connection_test_support:cid_reissue_timer(S3)).

%% Outside connected the timer only clears itself, also with
%% replacements owed.
timer_after_close_issues_nothing_test() ->
    S0 = lists:foldl(fun(_, S) -> retire_all(S) end, full(), lists:seq(1, 5)),
    ?assertEqual(0, active(S0)),
    Ref = quic_connection_test_support:cid_reissue_timer(S0),
    Next = quic_connection_test_support:next_local_cid_seq(S0),
    {keep_state, S1} =
        quic_connection:handle_common_event(info, {timeout, Ref, cid_reissue}, draining, S0),
    cancel(S0),
    ?assertEqual(Next, quic_connection_test_support:next_local_cid_seq(S1)),
    ?assertEqual(undefined, quic_connection_test_support:cid_reissue_timer(S1)).

%%====================================================================
%% Helpers
%%====================================================================

full() ->
    S0 = quic_connection_test_support:state_for_cid_limit(2),
    S1 = quic_connection_test_support:state_set(S0, peer_active_cid_limit, ?PEER_LIMIT),
    S2 = quic_connection:issue_new_connection_ids(S1),
    ?assertEqual(?PEER_LIMIT, active(S2)),
    ?assertEqual(undefined, quic_connection_test_support:cid_reissue_timer(S2)),
    S2.

active(S) ->
    length(quic_connection_test_support:local_cids(S)).

retire_all(S) ->
    quic_connection_test_support:drop_pending(retire_each(S)).

retire_each(S) ->
    lists:foldl(
        fun(#cid_entry{seq_num = Seq}, Acc) ->
            quic_connection:handle_retire_connection_id(Seq, Acc)
        end,
        S,
        quic_connection_test_support:local_cids(S)
    ).

retire_from(_Seq, 0, S) ->
    S;
retire_from(Seq, N, S) ->
    case quic_connection_test_support:close_reason(S) of
        undefined ->
            S1 = quic_connection:handle_retire_connection_id(Seq, S),
            retire_from(Seq + 1, N - 1, quic_connection_test_support:drop_pending(S1));
        _ ->
            S
    end.

fire(S) ->
    Ref = quic_connection_test_support:cid_reissue_timer(S),
    ?assert(is_reference(Ref)),
    _ = erlang:cancel_timer(Ref),
    {keep_state, S1} =
        quic_connection:handle_common_event(info, {timeout, Ref, cid_reissue}, connected, S),
    quic_connection_test_support:drop_pending(S1).

cancel(S) ->
    case quic_connection_test_support:cid_reissue_timer(S) of
        undefined -> ok;
        Ref -> erlang:cancel_timer(Ref)
    end.
