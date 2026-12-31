%%% -*- erlang -*-
%%%
%%% The connection ID pools (RFC 9000 Section 5.1).
%%%
%%% Sequence 0 is the handshake CID on both sides and counts against the
%%% active_connection_id_limit, so the token-storage cases here start from a
%%% pool that already holds it: a reset token must never be what creates it.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_cid_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").

-define(OUR_SCID, <<"own-cid0">>).
-define(PEER_SCID, <<1, 2, 3, 4, 5, 6, 7, 8>>).

%%====================================================================
%% The peer's reset token
%%====================================================================

%% The token fills in the sequence-0 entry the peer's Initial installed.
records_token_against_sequence_zero_test() ->
    Token = crypto:strong_rand_bytes(16),
    Pool = quic_cid:record_initial_reset_token(peer_pool(), Token),
    ?assertMatch(
        [
            #cid_entry{
                seq_num = 0, cid = ?PEER_SCID, stateless_reset_token = Token, status = active
            }
        ],
        quic_cid:peer_entries(Pool)
    ).

%% No token leaves the pool untouched.
absent_token_leaves_the_pool_test() ->
    Pool = peer_pool(),
    ?assertEqual(
        quic_cid:peer_entries(Pool),
        quic_cid:peer_entries(quic_cid:record_initial_reset_token(Pool, undefined))
    ).

%% A token alone never creates sequence 0: that entry comes from the peer's
%% Initial, so limit accounting cannot depend on a token the peer may not
%% send. A client never sends one (RFC 9000 Section 18.2).
token_alone_does_not_create_sequence_zero_test() ->
    Empty = quic_cid:new(?OUR_SCID, 2),
    Pool = quic_cid:record_initial_reset_token(Empty, crypto:strong_rand_bytes(16)),
    ?assertEqual([], quic_cid:peer_entries(Pool)).

%% An entry that already carries a token keeps it.
existing_token_is_kept_test() ->
    Pool0 = quic_cid:record_initial_reset_token(peer_pool(), <<9:128>>),
    Pool1 = quic_cid:record_initial_reset_token(Pool0, crypto:strong_rand_bytes(16)),
    ?assertMatch(
        [#cid_entry{seq_num = 0, stateless_reset_token = <<9:128>>}],
        quic_cid:peer_entries(Pool1)
    ).

%%====================================================================
%% Taking the peer's CIDs
%%====================================================================

%% The same sequence with the same CID and token is idempotent, not an
%% error (RFC 9000 Section 19.15).
duplicate_is_idempotent_test() ->
    Token = crypto:strong_rand_bytes(16),
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, Token),
    ?assertMatch({duplicate, Pool1}, quic_cid:add_peer_cid(Pool1, 1, 0, <<1:64>>, Token)).

%% The same sequence carrying a different CID is a protocol violation.
sequence_reuse_is_reported_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    ?assertEqual(
        {error, {reuse, 1}}, quic_cid:add_peer_cid(Pool1, 1, 0, <<9:64>>, undefined)
    ).

%% The limit counts sequence 0, so a limit of 2 leaves room for one more.
limit_counts_the_handshake_cid_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    ?assertEqual(2, quic_cid:peer_active_count(Pool1)),
    ?assertEqual(
        {error, limit_exceeded}, quic_cid:add_peer_cid(Pool1, 2, 0, <<2:64>>, undefined)
    ).

%% retire_prior_to reports what it retires, and the entries stay until
%% their retirement is acknowledged, so a retired DCID can still be
%% replaced first.
retirement_reports_sequences_then_prunes_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, ToRetire} = quic_cid:add_peer_cid(Pool1, 2, 2, <<2:64>>, undefined),
    ?assertEqual([0, 1], lists:sort(ToRetire)),
    ?assertEqual(3, length(quic_cid:peer_entries(Pool2))),
    ?assertEqual(
        [2], [
            S
         || #cid_entry{seq_num = S} <- quic_cid:peer_entries(
                quic_cid:prune_retired_peer(Pool2, ToRetire)
            )
        ]
    ).

%% RFC 9000 Section 19.15: a CID below a retire_prior_to already received
%% is retired on arrival rather than counted against the limit. msquic
%% sent sequences 2 and 3 retiring everything below 2, then retransmitted
%% the lost frame carrying sequence 1.
late_cid_below_retire_prior_to_is_retired_test() ->
    {ok, Pool1, [0]} = quic_cid:add_peer_cid(peer_pool(), 2, 1, <<2:64>>, undefined),
    {ok, Pool2, []} = quic_cid:add_peer_cid(
        quic_cid:prune_retired_peer(Pool1, [0]), 3, 2, <<3:64>>, undefined
    ),
    {ok, Pool3, [1]} = quic_cid:add_peer_cid(Pool2, 1, 0, <<1:64>>, undefined),
    ?assertEqual(2, quic_cid:peer_active_count(Pool3)),
    ?assertEqual(
        [2, 3],
        lists:sort([
            S
         || #cid_entry{seq_num = S} <- quic_cid:peer_entries(
                quic_cid:prune_retired_peer(Pool3, [1])
            )
        ])
    ).

%% A NEW_CONNECTION_ID retired on arrival and sent again is a duplicate:
%% it is retired once.
repeated_retired_on_arrival_is_a_duplicate_test() ->
    {ok, Pool1, [0]} = quic_cid:add_peer_cid(peer_pool(), 2, 2, <<2:64>>, undefined),
    {ok, Pool2, [1]} = quic_cid:add_peer_cid(Pool1, 1, 0, <<1:64>>, undefined),
    ?assertEqual({duplicate, Pool2}, quic_cid:add_peer_cid(Pool2, 1, 0, <<1:64>>, undefined)),
    ?assertMatch(
        {error, {reuse, 1}}, quic_cid:add_peer_cid(Pool2, 1, 0, <<9:64>>, undefined)
    ).

%% Only acknowledged retirements leave the pool.
%% RFC 9000 Section 5.1.2: a retired CID stays unusable once its entry is
%% gone, and is neither kept nor gone back to.
a_pruned_cid_is_not_usable_test() ->
    Pool0 = quic_cid:set_initial_peer_cid(quic_cid:new(<<"own">>, 2), <<"first">>, undefined),
    {ok, Pool1, [0]} = quic_cid:add_peer_cid(Pool0, 1, 1, <<"second">>, <<1:128>>),
    lists:foreach(
        fun(Pool) ->
            ?assertNot(quic_cid:usable(Pool, <<"first">>)),
            ?assert(quic_cid:usable(Pool, <<"second">>)),
            ?assertEqual(
                {ok, <<"second">>}, quic_cid:replacement_for_retired_dcid(Pool, <<"first">>)
            ),
            ?assertEqual(keep, quic_cid:replacement_for_retired_dcid(Pool, <<"second">>)),
            ?assertEqual(
                {ok, <<"second">>}, quic_cid:dcid_to_go_back_to(Pool, <<"first">>, <<"other">>)
            ),
            ?assertEqual(
                {ok, <<"second">>}, quic_cid:dcid_to_go_back_to(Pool, <<"second">>, <<"first">>)
            )
        end,
        [Pool1, quic_cid:prune_retired_peer(Pool1, [0])]
    ).

%% RFC 9000 Section 19.15: a late copy of the frame that gave a retired CID
%% neither brings it back nor is an error, with or without room for it.
a_late_copy_does_not_revive_a_retired_cid_test() ->
    Pool0 = quic_cid:set_initial_peer_cid(quic_cid:new(<<"own">>, 2), <<"first">>, undefined),
    {ok, Pool1, []} = quic_cid:add_peer_cid(Pool0, 1, 0, <<"second">>, <<1:128>>),
    {ok, Pool2, 1} = quic_cid:retire_peer(Pool1, <<"second">>),
    Room = quic_cid:prune_retired_peer(Pool2, [1]),
    {ok, Full, []} = quic_cid:add_peer_cid(Room, 2, 0, <<"third">>, <<2:128>>),
    lists:foreach(
        fun(Pool) ->
            ?assertEqual(
                {duplicate, Pool}, quic_cid:add_peer_cid(Pool, 1, 0, <<"second">>, <<1:128>>)
            ),
            ?assertNot(quic_cid:usable(Pool, <<"second">>))
        end,
        [Pool2, Room, Full]
    ),
    %% One that is only late, not repeated, is still taken.
    {ok, Skipped, []} = quic_cid:add_peer_cid(Room, 3, 0, <<"fourth">>, <<3:128>>),
    {ok, Gap, 3} = quic_cid:retire_peer(Skipped, <<"fourth">>),
    ?assertMatch(
        {ok, _, []},
        quic_cid:add_peer_cid(quic_cid:prune_retired_peer(Gap, [3]), 2, 0, <<"third">>, <<2:128>>)
    ).

%% What is remembered of retired CIDs stays small, also for a peer that
%% skips numbers.
retired_sequence_numbers_take_little_room_test() ->
    Give = fun(Step) ->
        lists:foldl(
            fun(N, P0) ->
                CID = <<N:64>>,
                {ok, P1, []} = quic_cid:add_peer_cid(P0, N * Step, 0, CID, <<N:128>>),
                {ok, P2, Seq} = quic_cid:retire_peer(P1, CID),
                quic_cid:prune_retired_peer(P2, [Seq])
            end,
            quic_cid:set_initial_peer_cid(quic_cid:new(<<"own">>, 2), <<"first">>, undefined),
            lists:seq(1, 1000)
        )
    end,
    ?assertEqual([{1, 1000}], (Give(1))#cid_pool_state.peer_gone),
    Gaps = (Give(3))#cid_pool_state.peer_gone,
    ?assertEqual(64 + 8 * 2, length(Gaps)),
    ?assertEqual({3, 3000}, {element(1, hd(Gaps)), element(2, lists:last(Gaps))}).

%% With no spare there is none to go back with: the one in use is on another
%% path, given to it or taken when the peer retired the one before (RFC 9000
%% Section 9.5).
the_cid_in_use_is_not_one_to_go_back_with_test() ->
    Pool0 = quic_cid:set_initial_peer_cid(quic_cid:new(<<"own">>, 2), <<"first">>, undefined),
    {ok, Pool1, [0]} = quic_cid:add_peer_cid(Pool0, 1, 1, <<"second">>, <<1:128>>),
    ?assertEqual(none, quic_cid:dcid_to_go_back_to(Pool1, <<"first">>, <<"second">>)),
    {ok, Pool2, <<"second">>, 1} = quic_cid:bind_replacement(Pool1, path, <<"first">>),
    Pool = quic_cid:prune_retired_peer(Pool2, [0]),
    ?assertEqual(keep, quic_cid:replacement_for_retired_dcid(Pool, <<"first">>)),
    ?assertEqual(none, quic_cid:dcid_to_go_back_to(Pool, <<"first">>, <<"second">>)).

%% A peer with a zero-length CID gives no other and retires none (Section
%% 5.1.1).
a_zero_length_cid_is_always_usable_test() ->
    Empty = quic_cid:new(<<"own">>, 2),
    lists:foreach(
        fun(Pool) ->
            ?assert(quic_cid:usable(Pool, <<>>)),
            ?assertEqual(keep, quic_cid:replacement_for_retired_dcid(Pool, <<>>)),
            ?assertEqual({ok, <<>>}, quic_cid:dcid_to_go_back_to(Pool, <<>>, <<>>))
        end,
        [Empty, quic_cid:set_initial_peer_cid(Empty, <<>>, undefined)]
    ).

prune_keeps_unacknowledged_retirements_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, _} = quic_cid:add_peer_cid(Pool1, 2, 2, <<2:64>>, undefined),
    Seqs = fun(P) -> lists:sort([S || #cid_entry{seq_num = S} <- quic_cid:peer_entries(P)]) end,
    ?assertEqual([0, 1, 2], Seqs(quic_cid:prune_retired_peer(Pool2, []))),
    ?assertEqual([1, 2], Seqs(quic_cid:prune_retired_peer(Pool2, [0]))),
    %% An active CID is never pruned, whatever the sequence.
    ?assertEqual([0, 1, 2], Seqs(quic_cid:prune_retired_peer(Pool2, [2]))).

%% RFC 9000 Section 5.1.2: retirements awaiting acknowledgement are
%% bounded by twice our active_connection_id_limit (2 here).
unacknowledged_retirements_are_bounded_test() ->
    {Pool, Seq} = rotate(peer_pool(), 1, 4),
    ?assertEqual(4, retired_count(Pool)),
    ?assertEqual(
        {error, retire_limit_exceeded},
        quic_cid:add_peer_cid(Pool, Seq, Seq, <<Seq:64>>, undefined)
    ),
    %% Once the peer has acknowledged them there is room again.
    Acked = quic_cid:prune_retired_peer(Pool, lists:seq(0, Seq)),
    ?assertMatch({ok, _, [_]}, quic_cid:add_peer_cid(Acked, Seq, Seq, <<Seq:64>>, undefined)).

%% Each NEW_CONNECTION_ID from Seq retires the one before it.
rotate(Pool, Seq, 0) ->
    {Pool, Seq};
rotate(Pool, Seq, N) ->
    {ok, Pool1, [_]} = quic_cid:add_peer_cid(Pool, Seq, Seq, <<Seq:64>>, undefined),
    rotate(Pool1, Seq + 1, N - 1).

retired_count(Pool) ->
    length([E || #cid_entry{status = retired} = E <- quic_cid:peer_entries(Pool)]).

%% The retire_prior_to in force is the largest one received, not the one
%% on the frame at hand.
earlier_retire_prior_to_does_not_lower_the_bar_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, ToRetire} = quic_cid:add_peer_cid(Pool1, 3, 3, <<3:64>>, undefined),
    ?assertEqual([0, 1], lists:sort(ToRetire)),
    {ok, Pool3, [2]} = quic_cid:add_peer_cid(
        quic_cid:prune_retired_peer(Pool2, ToRetire), 2, 2, <<2:64>>, undefined
    ),
    ?assertEqual(1, quic_cid:peer_active_count(Pool3)).

%% A retired current DCID is replaced by an active one; an unretired DCID is
%% kept.
replacement_only_for_a_retired_dcid_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    ?assertEqual(keep, quic_cid:replacement_for_retired_dcid(Pool1, <<1:64>>)),
    {ok, Pool2, _} = quic_cid:add_peer_cid(Pool1, 2, 2, <<2:64>>, undefined),
    ?assertEqual({ok, <<2:64>>}, quic_cid:replacement_for_retired_dcid(Pool2, ?PEER_SCID)).

%%====================================================================
%% Binding a CID to a path and retiring it
%%====================================================================

%% A CID bound to one path is never offered to another: RFC 9000
%% Section 9.5 forbids the same CID appearing on two paths.
binding_takes_a_cid_out_of_circulation_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, CID, Seq} = quic_cid:bind_peer_cid(Pool1, path_a, ?PEER_SCID),
    ?assertEqual(1, Seq),
    ?assertEqual(<<1:64>>, CID),
    ?assertEqual(none, quic_cid:bind_peer_cid(Pool2, path_b, ?PEER_SCID)),
    ?assertEqual(not_found, quic_cid:fresh_dcid(Pool2, ?PEER_SCID)).

%% Binding never hands back the CID already in use on the current path:
%% with only the handshake CID in the pool there is nothing to bind.
binding_skips_the_current_dcid_test() ->
    ?assertEqual(none, quic_cid:bind_peer_cid(peer_pool(), path_a, ?PEER_SCID)).

%% Retiring by CID reports the sequence number so the caller can send
%% RETIRE_CONNECTION_ID for it.
retire_peer_reports_the_sequence_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, Seq} = quic_cid:retire_peer(Pool1, <<1:64>>),
    ?assertEqual(1, Seq),
    ?assertEqual(1, quic_cid:peer_active_count(Pool2)),
    ?assertEqual([0], [S || #cid_entry{seq_num = S} <- quic_cid:peer_entries(Pool2), S =/= 1]).

%% An unknown CID and an already-retired one both answer not_found, so
%% the caller never has to guard before asking.
retire_peer_is_total_test() ->
    ?assertEqual(not_found, quic_cid:retire_peer(peer_pool(), <<"nope">>)),
    {ok, Pool1, _} = quic_cid:retire_peer(peer_pool(), ?PEER_SCID),
    ?assertEqual(not_found, quic_cid:retire_peer(Pool1, ?PEER_SCID)).

%% A bound CID is still retirable: a failed validation spends it.
bound_cid_can_be_retired_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, CID, _Seq} = quic_cid:bind_peer_cid(Pool1, path_a, ?PEER_SCID),
    ?assertEqual({ok, 1}, drop_pool(quic_cid:retire_peer(Pool2, CID))).

%% RFC 9000 Section 5.1.2: with twice the limit of retirements still
%% unacknowledged no path is given a CID, and one more acknowledgement
%% makes room. A retired current CID is replaced all the same.
no_binding_at_the_retire_limit_test() ->
    {ok, P1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    P2 = lists:foldl(
        fun(Seq, P) ->
            {ok, PA, []} = quic_cid:add_peer_cid(P, Seq, 0, <<Seq:64>>, undefined),
            {ok, PB, CID, Seq} = quic_cid:bind_peer_cid(PA, {path, Seq}, <<1:64>>),
            {ok, PC, Seq} = quic_cid:retire_peer(PB, CID),
            PC
        end,
        element(2, quic_cid:retire_peer(P1, ?PEER_SCID)),
        [2, 3, 4]
    ),
    {ok, P3, []} = quic_cid:add_peer_cid(P2, 5, 0, <<5:64>>, undefined),
    ?assertEqual(none, quic_cid:bind_peer_cid(P3, path_a, <<1:64>>)),
    ?assertEqual(not_found, quic_cid:fresh_dcid(P3, <<1:64>>)),
    ?assertEqual({ok, <<5:64>>}, quic_cid:replacement_for_retired_dcid(P3, ?PEER_SCID)),
    P4 = quic_cid:prune_retired_peer(P3, [2]),
    ?assertEqual({ok, <<5:64>>}, quic_cid:fresh_dcid(P4, <<1:64>>)),
    ?assertMatch({ok, _, <<5:64>>, 5}, quic_cid:bind_peer_cid(P4, path_a, <<1:64>>)).

%%====================================================================
%% Choosing a destination CID
%%====================================================================

%% fresh_dcid/2 skips the CID in use and returns another active one.
fresh_dcid_skips_the_current_test() ->
    ?assertEqual(not_found, quic_cid:fresh_dcid(peer_pool(), ?PEER_SCID)),
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    ?assertEqual({ok, <<1:64>>}, quic_cid:fresh_dcid(Pool1, ?PEER_SCID)),
    ?assertEqual({ok, ?PEER_SCID}, quic_cid:fresh_dcid(Pool1, <<1:64>>)).

%% A retired CID is not a candidate.
fresh_dcid_skips_retired_test() ->
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, undefined),
    {ok, Pool2, _} = quic_cid:retire_peer(Pool1, <<1:64>>),
    ?assertEqual(not_found, quic_cid:fresh_dcid(Pool2, ?PEER_SCID)).

%%====================================================================
%% Issuing our own CIDs
%%====================================================================

%% We issue up to the peer's limit, counting our own sequence 0, and each
%% CID comes back with the sequence number and token to advertise.
issue_fills_the_peer_limit_test() ->
    Pool0 = quic_cid:set_peer_active_limit(quic_cid:new(?OUR_SCID, 2), 3),
    ?assertEqual(2, quic_cid:replenish_needed(Pool0)),
    {Pool1, Issued} = quic_cid:issue(Pool0, quic_cid:replenish_needed(Pool0), undefined),
    ?assertEqual([1, 2], [Seq || {Seq, _CID, _Token} <- Issued]),
    ?assertEqual(3, quic_cid:local_active_count(Pool1)),
    ?assertEqual(0, quic_cid:replenish_needed(Pool1)).

%% Retiring a sequence we never issued is a protocol violation, not a
%% silent no-op (RFC 9000 Section 19.16).
retiring_an_unissued_sequence_is_reported_test() ->
    ?assertEqual({error, unissued}, quic_cid:retire_local(quic_cid:new(?OUR_SCID, 2), 7)).

%% Retirement hands back the CID so the caller can drop it from the
%% listener's routing table.
retire_local_returns_the_cid_test() ->
    {Pool1, [{Seq, CID, _Token}]} = quic_cid:issue(
        quic_cid:set_peer_active_limit(quic_cid:new(?OUR_SCID, 2), 2), 1, undefined
    ),
    ?assertEqual({ok, retired_pool(Pool1, Seq), CID}, quic_cid:retire_local(Pool1, Seq)).

%% A peer that keeps retiring keeps us issuing; the retired entries are
%% dropped, so the pool stays at the peer's limit.
retired_local_cids_are_dropped_test() ->
    Pool0 = quic_cid:set_peer_active_limit(quic_cid:new(?OUR_SCID, 2), 2),
    {Pool1, _} = quic_cid:issue(Pool0, 1, undefined),
    Pool = lists:foldl(fun retire_and_replenish/2, Pool1, lists:seq(0, 99)),
    ?assertEqual(
        [101, 100], [S || #cid_entry{seq_num = S} <- quic_cid:local_entries(Pool)]
    ).

%% Retiring the newest CID does not hand its sequence number out again.
sequence_numbers_are_not_reused_test() ->
    Pool0 = quic_cid:set_peer_active_limit(quic_cid:new(?OUR_SCID, 2), 3),
    {Pool1, _} = quic_cid:issue(Pool0, 1, undefined),
    Pool2 = retired_pool(Pool1, 1),
    {_Pool3, Issued} = quic_cid:issue(Pool2, 1, undefined),
    ?assertMatch([{2, _, _}], Issued).

%%====================================================================
%% Reset tokens
%%====================================================================

%% With a secret the token is derived, so a restarted listener holding the
%% same secret recomputes it. Without one it is random.
derived_token_matches_the_listener_test() ->
    Secret = crypto:strong_rand_bytes(32),
    CID = <<10, 11, 12, 13, 14, 15, 16, 17>>,
    ?assertEqual(
        quic_listener:compute_stateless_reset_token(Secret, CID),
        quic_cid:generate_reset_token(CID, Secret)
    ),
    ?assertNotEqual(
        quic_cid:generate_reset_token(CID, undefined),
        quic_cid:generate_reset_token(CID, undefined)
    ).

%% A token we hold matches its CID; an unknown one does not.
reset_token_lookup_test() ->
    Token = crypto:strong_rand_bytes(16),
    Pool = quic_cid:record_initial_reset_token(peer_pool(), Token),
    ?assertEqual({ok, ?PEER_SCID}, quic_cid:find_reset_token_match(Pool, ?PEER_SCID, Token)),
    ?assertEqual(
        not_found, quic_cid:find_reset_token_match(Pool, ?PEER_SCID, crypto:strong_rand_bytes(16))
    ).

%% An entry without a token is skipped rather than crashing the comparison.
tokenless_entry_is_skipped_test() ->
    ?assertEqual(
        not_found,
        quic_cid:find_reset_token_match(peer_pool(), ?PEER_SCID, crypto:strong_rand_bytes(16))
    ).

%% RFC 9000 Section 10.3.1: tokens of CIDs never used, or retired, are not
%% checked.
unused_cid_token_is_not_checked_test() ->
    Token = crypto:strong_rand_bytes(16),
    {ok, Pool, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, Token),
    ?assertEqual(not_found, quic_cid:find_reset_token_match(Pool, ?PEER_SCID, Token)),
    ?assertEqual({ok, <<1:64>>}, quic_cid:find_reset_token_match(Pool, <<1:64>>, Token)).

bound_cid_token_is_checked_test() ->
    Token = crypto:strong_rand_bytes(16),
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, Token),
    {ok, Pool2, _, _} = quic_cid:bind_peer_cid(Pool1, path_a, ?PEER_SCID),
    ?assertEqual({ok, <<1:64>>}, quic_cid:find_reset_token_match(Pool2, ?PEER_SCID, Token)).

retired_cid_token_is_not_checked_test() ->
    Token = crypto:strong_rand_bytes(16),
    {ok, Pool1, []} = quic_cid:add_peer_cid(peer_pool(), 1, 0, <<1:64>>, Token),
    {ok, Pool2, _} = quic_cid:add_peer_cid(Pool1, 2, 2, <<2:64>>, undefined),
    ?assertEqual(not_found, quic_cid:find_reset_token_match(Pool2, <<1:64>>, Token)).

%%====================================================================
%% Helpers
%%====================================================================

%% A pool holding both handshake CIDs, as the init paths and adopting the
%% peer's Initial build it.
peer_pool() ->
    quic_cid:set_initial_peer_cid(quic_cid:new(?OUR_SCID, 2), ?PEER_SCID, undefined).

retired_pool(Pool, Seq) ->
    {ok, Retired, _CID} = quic_cid:retire_local(Pool, Seq),
    Retired.

drop_pool({ok, _Pool, Seq}) -> {ok, Seq}.

%% RFC 9000 Section 5.1.1: the preferred_address CID is sequence 1, so
%% the first NEW_CONNECTION_ID after it is 2, and it can be retired.
preferred_address_cid_is_sequence_one_test() ->
    Secret = crypto:strong_rand_bytes(32),
    Pool0 = quic_cid:set_peer_active_limit(quic_cid:new(<<0:64>>, 2), 4),
    {Pool1, Seq, Token} = quic_cid:issue_cid(Pool0, <<1:64>>, Secret),
    ?assertEqual(1, Seq),
    ?assertEqual(16, byte_size(Token)),
    ?assertEqual(2, quic_cid:replenish_needed(Pool1)),
    {_Pool2, [{Next, _, _} | _]} = quic_cid:issue(Pool1, 2, Secret),
    ?assertEqual(2, Next),
    ?assertMatch({ok, _, <<1:64>>}, quic_cid:retire_local(Pool1, 1)).

retire_and_replenish(Seq, Pool0) ->
    Pool1 = retired_pool(Pool0, Seq),
    {Pool, _} = quic_cid:issue(Pool1, quic_cid:replenish_needed(Pool1), undefined),
    Pool.
