%%% -*- erlang -*-
%%%
%%% A server follows a client's new address at once and validates it in
%%% the background. When that validation fails it goes back to the last
%%% validated address (RFC 9000 Section 9.3.2).

-module(quic_path_validation_failure_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(OLD, {{127, 0, 0, 1}, 40000}).
-define(SPOOFED, {{127, 0, 0, 1}, 40001}).

reverts_to_the_validated_address_test() ->
    S1 = quic_connection:maybe_handle_address_change(?SPOOFED, 100, state()),
    ?assertEqual(?SPOOFED, S1#state.remote_addr),
    S2 = give_up(S1),
    ?assertEqual(?OLD, S2#state.remote_addr),
    ?assertEqual(idle, (S2#state.mig)#mig.migration_state).

reverts_after_a_move_during_the_handshake_test() ->
    S1 = quic_connection:challenge_handshake_peer(?SPOOFED, 100, true, state()),
    ?assertEqual(?SPOOFED, S1#state.remote_addr),
    ?assertNotEqual(
        undefined, (quic_connection_test_support:pending_peer_path(S1))#path_state.deadline
    ),
    S2 = give_up(S1),
    ?assertEqual(?OLD, S2#state.remote_addr).

%% The address left was never validated, so there is none to go back to:
%% the connection closes and nothing more is sent.
closes_silently_without_a_validated_address_test() ->
    with_socket(fun(Old, Sock) ->
        S1 = quic_connection:challenge_handshake_peer(
            ?SPOOFED, 100, false, (state())#state{remote_addr = Old}
        ),
        ?assertMatch({next_state, draining, _}, expire(S1)),
        {next_state, draining, S2} = expire(S1),
        ?assertEqual(path_validation_failed, S2#state.close_reason),
        S3 = quic_connection:closing_reply(Old, S2),
        _ = quic_connection:flush_event(S3, event),
        ?assertEqual({error, timeout}, gen_udp:recv(Sock, 0, 50))
    end).

%% A Handshake packet from the new address says nothing of the one left.
a_later_validation_does_not_cover_the_address_left_test() ->
    S0 = state(),
    Before = S0#state{hs = (S0#state.hs)#hs{address_validated = false}},
    After0 = S0#state{hs = (S0#state.hs)#hs{address_validated = true}},
    After = After0#state{pn_app = (After0#state.pn_app)#pn_space{largest_recv = 1}},
    S1 = quic_connection:follow_handshake_peer(?SPOOFED, 100, Before, After),
    ?assertEqual(?SPOOFED, S1#state.remote_addr),
    ?assertEqual(none, (S1#state.mig)#mig.validated_addr),
    ?assertMatch({next_state, draining, _}, expire(S1)).

%% Back to the unvalidated address: it is validated in turn, under the
%% same limit on what it is sent.
the_address_left_is_validated_when_the_peer_returns_test() ->
    S1 = quic_connection:challenge_handshake_peer(?SPOOFED, 100, false, state()),
    S2 = quic_connection:maybe_handle_address_change(?OLD, 200, S1),
    ?assertEqual(?OLD, S2#state.remote_addr),
    ?assertMatch(
        #path_state{remote_addr = ?OLD, bytes_received = 200},
        quic_connection_test_support:pending_peer_path(S2)
    ),
    ?assertMatch(N when is_integer(N), quic_connection:amp_room(S2)),
    ?assertMatch({next_state, draining, _}, expire(S2)).

%% RFC 9000 Section 9.3.3: the address left is challenged too, once the
%% client can answer.
the_address_left_in_the_handshake_is_challenged_test() ->
    with_socket(fun(Old, Sock) ->
        S1 = quic_connection:challenge_handshake_peer(
            ?SPOOFED, 100, true, (validated(state()))#state{remote_addr = Old}
        ),
        ?assertEqual({error, timeout}, gen_udp:recv(Sock, 0, 20)),
        _ = quic_connection:challenge_after_handshake(S1),
        {ok, {_, _, Challenge}} = gen_udp:recv(Sock, 0, 1000),
        ?assert(byte_size(Challenge) >= 1200)
    end).

%% Within the limit there when it was never validated. The short challenge
%% that fits is followed by a full one (Section 8.2.1), and the answer to
%% that makes it the address to go back to.
the_unvalidated_address_left_is_challenged_within_its_limit_test() ->
    with_socket(fun(Old, Sock) ->
        S1 = left_unvalidated(Old, 400, 600),
        {ok, {_, _, Short}} = gen_udp:recv(Sock, 0, 1000),
        ?assert(byte_size(Short) =< 600),
        #path_state{short_challenges = [Data]} = left(Old, S1),
        S2 = quic_connection:handle_path_response(Data, S1),
        {ok, {_, _, Full}} = gen_udp:recv(Sock, 0, 1000),
        ?assert(byte_size(Full) >= 1200),
        ?assertEqual(none, (S2#state.mig)#mig.validated_addr),
        S3 = quic_connection:handle_path_response((left(Old, S2))#path_state.challenge_data, S2),
        ?assertEqual(Old, (S3#state.mig)#mig.validated_addr),
        ?assertEqual(Old, (give_up(S3))#state.remote_addr)
    end).

%% The client left its first address, answered from a second one under a CID
%% of its own, and a third does not answer: the server goes back to the
%% second, under that CID.
a_validated_address_with_its_own_cid_is_gone_back_to_test() ->
    Second = {{127, 0, 0, 1}, 40002},
    S = validated(state()),
    {ok, Pool, _} = quic_cid:add_peer_cid(
        S#state.cid_pool_state, 1, 0, <<"cid-two2">>, binary:copy(<<1>>, 16)
    ),
    S0 = S#state{cid_pool_state = Pool},
    S1 = quic_connection:challenge_handshake_peer(?SPOOFED, 100, false, S0),
    Path = #path_state{
        remote_addr = Second,
        status = validating,
        challenge_data = <<7:64>>,
        dcid = <<"cid-two2">>,
        dcid_seq = 1
    },
    Mig = S1#state.mig,
    S2 = S1#state{mig = Mig#mig{alt_paths = [Path | Mig#mig.alt_paths]}},
    S3 = quic_connection:handle_path_response(<<7:64>>, S2),
    ?assertEqual(
        {Second, <<"cid-two2">>},
        {(S3#state.mig)#mig.validated_addr, (S3#state.mig)#mig.validated_dcid}
    ),
    S4 = give_up(S3),
    ?assertEqual({Second, <<"cid-two2">>}, {S4#state.remote_addr, S4#state.dcid}).

%% The CID the client was sent on the paths it left is retired with them:
%% it must not serve a path to come (Section 9.5).
the_cid_of_the_paths_left_is_not_used_again_test() ->
    S0 = validated(state()),
    {ok, Pool, _} = quic_cid:add_peer_cid(
        S0#state.cid_pool_state, 1, 0, <<"cid-two2">>, binary:copy(<<1>>, 16)
    ),
    S1 = quic_connection:challenge_handshake_peer(?SPOOFED, 100, false, S0#state{
        cid_pool_state = Pool
    }),
    S2 = give_up(answered_from({{127, 0, 0, 1}, 40002}, S1)),
    ?assertEqual(<<"cid-two2">>, S2#state.dcid),
    ?assertNot(quic_connection:has_unused_cid(S2)).

%% RFC 9000 Section 9.4: another IP is another path; another port is not.
a_validated_address_starts_with_new_estimates_test() ->
    S0 = validated(state()),
    Grown = quic_cc:on_packets_acked(
        quic_cc:on_packet_sent(S0#state.cc_state, 12000), 12000
    ),
    S1 = quic_connection:challenge_handshake_peer(?SPOOFED, 100, false, S0#state{cc_state = Grown}),
    Cwnd = fun(#state{cc_state = CC}) -> quic_cc:cwnd(CC) end,
    ?assert(Cwnd(S1) > Cwnd(S0)),
    ?assertEqual(Cwnd(S1), Cwnd(answered_from({{127, 0, 0, 1}, 40002}, S1))),
    ?assertEqual(Cwnd(S0), Cwnd(answered_from({{127, 0, 0, 9}, 40002}, S1))).

a_move_in_the_handshake_to_another_ip_starts_with_new_estimates_test() ->
    S0 = validated(state()),
    Grown = S0#state{
        cc_state = quic_cc:on_packets_acked(
            quic_cc:on_packet_sent(S0#state.cc_state, 12000), 12000
        )
    },
    Cwnd = fun(#state{cc_state = CC}) -> quic_cc:cwnd(CC) end,
    Validated = fun(Addr) ->
        S1 = quic_connection:challenge_handshake_peer(Addr, 5000, true, Grown),
        #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S1),
        S2 = quic_connection:handle_path_response(Data, S1),
        ?assertEqual(idle, (S2#state.mig)#mig.migration_state),
        Cwnd(S2)
    end,
    ?assertEqual(Cwnd(Grown), Validated(?SPOOFED)),
    ?assertEqual(Cwnd(S0), Validated({{127, 0, 0, 9}, 40001})),
    %% Then to another port there, before that was validated: still in the
    %% handshake, or after it.
    lists:foreach(
        fun({Known, Again}) ->
            S1 = quic_connection:challenge_handshake_peer(
                {{127, 0, 0, 9}, 40001}, 5000, Known, Grown
            ),
            S2 = Again({{127, 0, 0, 9}, 40002}, S1),
            #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S2),
            ?assertEqual(Cwnd(S0), Cwnd(quic_connection:handle_path_response(Data, S2)))
        end,
        [
            {true, fun(A, S) -> quic_connection:challenge_handshake_peer(A, 5000, true, S) end},
            {false, fun(A, S) -> quic_connection:maybe_handle_address_change(A, 5000, S) end}
        ]
    ).

%% RFC 9000 Section 9.5: without an unused CID a probe from an address the
%% client chose, which shows by a CID of ours it did not use yet, goes
%% unanswered. One under the same CID was moved by the network.
a_probe_needs_a_cid_to_be_answered_test() ->
    with_socket(fun(Prober, Sock) ->
        S0 = validated(state()),
        Answered = fun(PassDCID) ->
            Mig = (S0#state.mig)#mig{peer_dcid = <<"own-cid0">>, pass_dcid = PassDCID},
            _ = quic_connection:answer_probe_on_new_path(Prober, [<<1:64>>], S0#state{
                mig = Mig#mig{pass_rx = 1200}
            }),
            length(received(Sock))
        end,
        ?assertEqual(0, Answered(<<"own-cid1">>)),
        ?assertEqual(1, Answered(<<"own-cid0">>))
    end).

%% The client retires the CID of its validated path with each new one, and
%% moves to an address that does not answer. What waits to be acknowledged
%% stays bounded, and the server never goes back to a retired CID.
retirements_of_a_moving_client_are_bounded_test() ->
    S0 = validated(state()),
    Retired = fun(#state{cid_pool_state = Pool}) ->
        [C || #cid_entry{status = retired, cid = C} <- quic_cid:peer_entries(Pool)]
    end,
    Move = fun
        (_N, #state{close_reason = Reason} = S) when Reason =/= undefined -> S;
        (N, S) ->
            CID = <<"cid", N:40>>,
            S1 = quic_connection:maybe_handle_address_change(
                {{127, 0, 0, 1 + N rem 200}, 41000}, 1200, S
            ),
            Frame = {new_connection_id, N, N, CID, crypto:strong_rand_bytes(16)},
            #state{mig = Mig} = S2 = quic_connection:process_frame(app, Frame, S1),
            S3 =
                case Mig#mig.pending_peer_validation of
                    undefined -> S2;
                    _ when S2#state.close_reason =/= undefined -> S2;
                    _ -> give_up(S2)
                end,
            ?assert(length(Retired(S3)) =< 8),
            S3#state.close_reason =/= undefined orelse
                ?assertNot(lists:member(S3#state.dcid, Retired(S3))),
            S3
    end,
    Last = lists:foldl(Move, S0, lists:seq(1, 200)),
    ?assertMatch({transport, ?QUIC_CONNECTION_ID_LIMIT_ERROR, _}, Last#state.close_reason).

%% The path from Addr, under a CID of its own, answers its challenge.
answered_from(Addr, #state{mig = Mig} = State) ->
    Path = #path_state{
        remote_addr = Addr,
        status = validating,
        challenge_data = <<7:64>>,
        dcid = <<"cid-two2">>,
        dcid_seq = 1
    },
    quic_connection:handle_path_response(<<7:64>>, State#state{
        mig = Mig#mig{alt_paths = [Path | Mig#mig.alt_paths]}
    }).

nothing_is_sent_past_the_limit_of_the_address_left_test() ->
    with_socket(fun(Old, Sock) ->
        _ = left_unvalidated(Old, 400, 1200),
        ?assertEqual({error, timeout}, gen_udp:recv(Sock, 0, 50))
    end).

%% Its later packets raise the limit and what they are answered counts.
probes_from_the_address_left_stay_within_its_limit_test() ->
    with_socket(fun(Old, Sock) ->
        S1 = left_unvalidated(Old, 400, 600),
        lists:foldl(
            fun(N, S) ->
                S2 = quic_connection:account_path_recv(Old, undefined, 35, S#state{
                    current_packet_via = undefined
                }),
                quic_connection:send_path_response_to_addr(Old, [<<N:64>>], S2)
            end,
            S1,
            lists:seq(1, 20)
        ),
        Sent = lists:sum([byte_size(D) || D <- received(Sock)]),
        ?assert(600 + Sent =< 3 * (400 + 20 * 35))
    end).

%% The client left Old, which had sent Rx bytes and been sent Tx, and its
%% handshake is over.
left_unvalidated(Old, Rx, Tx) ->
    #state{hs = Hs} = S = validated(state()),
    quic_connection:challenge_after_handshake(
        quic_connection:challenge_handshake_peer(?SPOOFED, 100, false, S#state{
            remote_addr = Old, hs = Hs#hs{amp_rx = Rx + 100, amp_tx = Tx}
        })
    ).

left(Addr, State) ->
    [Path] = [
        P
     || #path_state{remote_addr = A} = P <- quic_connection_test_support:alt_paths(State),
        A =:= Addr
    ],
    Path.

received(Sock) ->
    case gen_udp:recv(Sock, 0, 50) of
        {ok, {_, _, D}} -> [D | received(Sock)];
        {error, timeout} -> []
    end.

validated(#state{hs = Hs} = S) -> S#state{hs = Hs#hs{address_validated = true}}.

%% Another IP this time, and the peer has given no CID to spare: a newer
%% packet still brings the server back from an address someone made up.
a_newer_packet_ends_a_spurious_move_to_another_ip_test() ->
    Far = {{127, 0, 0, 9}, 40001},
    S1 = quic_connection:challenge_handshake_peer(Far, 100, false, state()),
    S2 = quic_connection:maybe_handle_address_change(?OLD, 200, S1),
    ?assertEqual(?OLD, S2#state.remote_addr),
    ?assertEqual(S1#state.dcid, S2#state.dcid),
    ?assertMatch(
        #path_state{remote_addr = ?OLD, bytes_received = 200},
        quic_connection_test_support:pending_peer_path(S2)
    ),
    ?assert(quic_connection:amp_room(S2) =< 600),
    %% And on to a third one.
    S3 = quic_connection:maybe_handle_address_change(Far, 300, S2),
    ?assertEqual(Far, S3#state.remote_addr),
    ?assertMatch({next_state, draining, _}, expire(S3)).

%% The timer of the connection fires after the deadline.
expire(#state{mig = Mig} = S) ->
    Token = make_ref(),
    Pending = Mig#mig.pending_peer_validation,
    Expired = Pending#path_state{deadline = erlang:monotonic_time(millisecond) - 1},
    quic_connection:connected(
        info,
        {path_validation_timeout, Token},
        S#state{mig = Mig#mig{pending_peer_validation = Expired, path_validation_token = Token}}
    ).

with_socket(F) ->
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Sock),
    try
        F({{127, 0, 0, 1}, Port}, Sock)
    after
        gen_udp:close(Sock)
    end.

give_up(#state{mig = Mig} = S) ->
    Pending = Mig#mig.pending_peer_validation,
    Expired = Pending#path_state{deadline = erlang:monotonic_time(millisecond) - 1},
    S1 = S#state{mig = Mig#mig{pending_peer_validation = Expired}},
    {keep_state, S2} = quic_connection:handle_path_validation_timeout(S1),
    S2.

state() ->
    S0 = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    S0#state{remote_addr = ?OLD, owner = self(), pmtu_state = quic_pmtu:new()}.
