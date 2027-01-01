%%% -*- erlang -*-
%%%
%%% Until a client's new address is validated, the server sends it at
%%% most three times what it received from it (RFC 9000 Sections 8 and
%%% 9.3.1), and pads a path probe only as far as that allows (Section
%%% 8.2.1). What does not fit waits for more data or for validation.
%%% The same holds for answers to probes from an address on no path.

-module(quic_unvalidated_address_limit_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(OLD, {{127, 0, 0, 1}, 40000}).
-define(SPOOFED, {{127, 0, 0, 1}, 40001}).

holds_data_beyond_three_times_received_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, state()),
        [Challenge] = recv_all(Sock),
        ?assert(byte_size(Challenge) =< 300),
        S2 = quic_connection:send_frame({stream, 0, 0, binary:copy(<<"x">>, 1000), false}, S1),
        ?assertEqual([], recv_all(Sock)),
        S3 = recv(2, 400, Peer, S2),
        ?assertMatch([D] when byte_size(D) > 1000, recv_all(Sock)),
        ?assertEqual(Peer, S3#state.remote_addr)
    end).

validation_releases_held_data_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, state()),
        _ = recv_all(Sock),
        S2 = quic_connection:send_frame({stream, 0, 0, binary:copy(<<"x">>, 1000), false}, S1),
        ?assertEqual([], recv_all(Sock)),
        #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S2),
        S3 = quic_connection:handle_path_response(Data, S2),
        ?assert(lists:any(fun(D) -> byte_size(D) > 1000 end, recv_all(Sock))),
        ?assertEqual(Peer, S3#state.remote_addr)
    end).

answer_to_a_short_challenge_needs_a_full_size_one_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, state()),
        _ = recv_all(Sock),
        #path_state{challenge_data = Short} = quic_connection_test_support:pending_peer_path(S1),
        S2 = quic_connection:handle_path_response(Short, S1),
        ?assertMatch([D] when byte_size(D) >= 1200, recv_all(Sock)),
        #path_state{challenge_data = Full} = quic_connection_test_support:pending_peer_path(S2),
        S3 = quic_connection:handle_path_response(Full, S2),
        ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S3)),
        ?assertEqual(Peer, S3#state.remote_addr)
    end).

answer_to_a_full_size_challenge_validates_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 500, Peer, state()),
        ?assertMatch([D] when byte_size(D) >= 1200, recv_all(Sock)),
        #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S1),
        S2 = quic_connection:handle_path_response(Data, S1),
        ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S2))
    end).

a_response_the_limit_leaves_no_room_for_is_not_sent_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, state()),
        _ = recv_all(Sock),
        S = quic_connection:send_path_response_to_addr(Peer, [<<"response">>], S1),
        ?assertEqual([], recv_all(Sock)),
        ?assertEqual(Peer, S#state.remote_addr)
    end).

probe_answer_stays_within_three_times_received_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = probe(1, 60, Peer, with_spare_cid(state())),
        [Answer] = recv_all(Sock),
        ?assert(byte_size(Answer) =< 180),
        ?assertMatch(
            [#path_state{challenge_data = undefined}], quic_connection_test_support:alt_paths(S1)
        ),
        _ = probe(2, 60, Peer, S1),
        ?assertMatch([D] when byte_size(D) =< 360 - byte_size(Answer), recv_all(Sock))
    end).

probe_answer_is_padded_when_the_limit_allows_test() ->
    with_peer(fun(Peer, Sock) ->
        S = probe(1, 400, Peer, with_spare_cid(state())),
        ?assertMatch([D] when byte_size(D) >= 1200, recv_all(Sock)),
        ?assertMatch(
            [#path_state{challenge_data = <<_:64>>}], quic_connection_test_support:alt_paths(S)
        )
    end).

a_short_probe_answer_challenges_the_address_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = probe(1, 60, Peer, with_spare_cid(state())),
        [Answer] = recv_all(Sock),
        ?assert(byte_size(Answer) =< 180),
        [#path_state{challenge_data = undefined, short_challenges = [Data]}] =
            quic_connection_test_support:alt_paths(S1),
        S2 = quic_connection:handle_path_response(Data, S1),
        ?assertMatch([D] when byte_size(D) >= 1200, recv_all(Sock)),
        ?assertMatch(
            [#path_state{status = validating, challenge_data = <<_:64>>, short_challenges = []}],
            quic_connection_test_support:alt_paths(S2)
        )
    end).

%% A path keeps its two latest short challenges (RFC 9000 Section 8.2.1).
short_probe_answers_keep_two_challenges_test() ->
    with_peer(fun(Peer, Sock) ->
        S = lists:foldl(
            fun(PN, S0) -> probe(PN, 60, Peer, S0) end, with_spare_cid(state()), lists:seq(1, 8)
        ),
        Answers = recv_all(Sock),
        ?assertEqual(8, length(Answers)),
        [#path_state{challenge_data = undefined, short_challenges = Short}] =
            quic_connection_test_support:alt_paths(S),
        ?assertEqual(2, length(Short)),
        [Last, Previous] = Short,
        S1 = quic_connection:handle_path_response(Previous, S),
        ?assertMatch([D] when byte_size(D) >= 1200, recv_all(Sock)),
        ?assertMatch(
            [#path_state{challenge_data = <<_:64>>, short_challenges = []}],
            quic_connection_test_support:alt_paths(S1)
        ),
        ?assertNotEqual(Last, Previous)
    end).

a_validating_path_keeps_two_short_challenges_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, state()),
        _ = recv_all(Sock),
        #path_state{challenge_data = First, short_challenges = [First]} =
            quic_connection_test_support:pending_peer_path(S1),
        S = lists:foldl(fun short_challenge/2, S1, [First, <<2:64>>, <<3:64>>, <<3:64>>]),
        ?assertMatch(
            #path_state{short_challenges = [<<3:64>>, <<2:64>>]},
            quic_connection_test_support:pending_peer_path(S)
        )
    end).

short_challenge(Data, #state{mig = #mig{pending_peer_validation = Path} = Mig} = State) ->
    S = State#state{
        mig = Mig#mig{pending_peer_validation = Path#path_state{challenge_data = Data}}
    },
    quic_connection:note_short_challenge(Data, 100, S).

a_server_keeps_the_latest_probed_paths_test() ->
    Addrs = [{{127, 0, 0, 1}, 40100 + N} || N <- lists:seq(1, 10)],
    S = lists:foldl(
        fun({PN, Addr}, S0) -> probe(PN, 60, Addr, S0) end,
        with_spare_cid(state()),
        lists:zip(lists:seq(1, 10), Addrs)
    ),
    Kept = [A || #path_state{remote_addr = A} <- quic_connection_test_support:alt_paths(S)],
    ?assertEqual(lists:reverse(lists:nthtail(6, Addrs)), Kept),
    ?assertEqual(not_found, quic_cid:retire_peer(S#state.cid_pool_state, <<1:64>>)).

holds_data_to_a_second_address_during_the_handshake_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = hs_recv(1, 100, ?SPOOFED, handshaking()),
        S2 = hs_recv(2, 100, Peer, S1),
        ?assertEqual(Peer, S2#state.remote_addr),
        ?assertMatch([C] when byte_size(C) =< 300, recv_all(Sock)),
        _ = quic_connection:send_frame({stream, 0, 0, binary:copy(<<"x">>, 1000), false}, S2),
        ?assertEqual([], recv_all(Sock))
    end).

handshake_packets_to_a_new_address_stay_within_three_times_received_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = hs_recv(1, 100, Peer, hs_sending(handshaking())),
        S2 = send_crypto(S1),
        ?assertEqual(Peer, S2#state.remote_addr),
        First = lists:sum([byte_size(D) || D <- recv_all(Sock)]),
        ?assert(First > 0 andalso First =< 300),
        S3 = hs_recv(2, 1200, Peer, S2),
        Rest = lists:sum([byte_size(D) || D <- recv_all(Sock)]),
        ?assert(First + Rest > 1000),
        ?assertEqual([], quic_connection_test_support:pending_hs(S3, handshake))
    end).

%% A large queued Handshake CRYPTO chunk is split to fit small client
%% packets (such as unpadded Handshake ACKs) while staying strictly within
%% three times what arrived, and leaves the contiguous tail queued until
%% drained.
handshake_crypto_splits_across_small_budgets_test() ->
    unvalidated(60, fun(Sock, #state{remote_addr = Peer} = S0) ->
        Payload = iolist_to_binary([<<(N rem 256)>> || N <- lists:seq(1, 600)]),
        %% First packet gives 3 * 60 = 180 bytes of budget: not enough for
        %% the whole 600-byte chunk, enough for a split prefix.
        Frame = {crypto, 0, Payload},
        S1 = quic_connection:send_handshake_packet(quic_frame:encode(Frame), [Frame], S0),
        FirstSent = lists:sum([byte_size(D) || D <- recv_all(Sock)]),
        ?assert(FirstSent > 0 andalso FirstSent =< 180),
        [{_, [{crypto, Off1, Tail1}]}] = quic_connection_test_support:pending_hs(S1, handshake),
        ?assert(Off1 >= 16 andalso Off1 < byte_size(Payload)),
        ?assertEqual(binary:part(Payload, Off1, byte_size(Payload) - Off1), Tail1),
        %% Keep feeding 60-byte packets until the whole CRYPTO payload has
        %% drained; every step stays within its 3x limit.
        {Final, TotalSent, TotalRx} = lists:foldl(
            fun(_, {AccS, AccSent, AccRx}) ->
                case quic_connection_test_support:pending_hs(AccS, handshake) of
                    [] ->
                        {AccS, AccSent, AccRx};
                    _ ->
                        Next = quic_connection:handle_packet(Peer, binary:copy(<<0>>, 60), AccS),
                        Sent = lists:sum([byte_size(D) || D <- recv_all(Sock)]),
                        ?assert(Sent > 0),
                        ?assert(AccSent + Sent =< 3 * (AccRx + 60)),
                        {Next, AccSent + Sent, AccRx + 60}
                end
            end,
            {S1, FirstSent, 60},
            lists:seq(2, 12)
        ),
        ?assertEqual([], quic_connection_test_support:pending_hs(Final, handshake)),
        ?assert(TotalSent > byte_size(Payload)),
        ?assert(TotalSent =< 3 * TotalRx)
    end).

%% When the remaining budget cannot fit even the minimum split slice,
%% nothing is sent and the queued CRYPTO frame stays intact.
handshake_crypto_does_not_split_below_minimum_budget_test() ->
    unvalidated(20, fun(Sock, S0) ->
        %% 3 * 20 = 60 bytes of room, less than header + 16-byte minimum slice.
        Frame = {crypto, 0, binary:copy(<<"c">>, 400)},
        S1 = quic_connection:send_handshake_packet(quic_frame:encode(Frame), [Frame], S0),
        ?assertEqual([], recv_all(Sock)),
        ?assertMatch([{_, [Frame]}], quic_connection_test_support:pending_hs(S1, handshake)),
        ?assertEqual(0, (S1#state.hs)#hs.amp_tx)
    end).

budget_from_the_first_address_does_not_cover_a_new_one_test() ->
    with_peer(fun(Peer, Sock) ->
        #state{hs = Hs} = S0 = hs_sending(handshaking()),
        S1 = hs_recv(1, 100, Peer, S0#state{hs = Hs#hs{address_validated = false, amp_rx = 5000}}),
        _ = send_crypto(S1),
        ?assert(lists:sum([byte_size(D) || D <- recv_all(Sock)]) =< 300)
    end).

%% 0-RTT data is acknowledged in 1-RTT packets, before the client's address is
%% validated. They count for its limit like the handshake (Section 8.1).
an_acknowledgement_before_validation_counts_test() ->
    unvalidated(400, fun(Sock, S0) ->
        S1 = quic_connection:send_app_ack(owing_ack(S0)),
        [Ack] = recv_all(Sock),
        ?assertEqual(byte_size(Ack), (S1#state.hs)#hs.amp_tx),
        ?assertEqual(1200 - byte_size(Ack), quic_connection:hs_room(S1))
    end).

%% With nothing left of the limit it waits, and goes out once the client sends
%% more or its address is validated.
an_acknowledgement_over_the_limit_waits_test() ->
    unvalidated(400, fun(Sock, #state{hs = Hs, remote_addr = Peer} = S0) ->
        Full = S0#state{hs = Hs#hs{amp_tx = 1200}},
        S1 = quic_connection:send_app_ack(owing_ack(Full)),
        ?assertEqual([], recv_all(Sock)),
        ?assertEqual(1200, (S1#state.hs)#hs.amp_tx),
        S2 = quic_connection:handle_packet(Peer, binary:copy(<<0>>, 100), S1),
        [Ack] = recv_all(Sock),
        ?assertEqual(1200 + byte_size(Ack), (S2#state.hs)#hs.amp_tx),
        S3 = quic_connection:amp_mark_validated(handshake, S1),
        ?assertMatch(#state{}, quic_connection:send_blocked(S3)),
        ?assertMatch([Ack], recv_all(Sock))
    end).

%% The bytes of the acknowledgement are not there for the handshake any more.
the_handshake_and_acknowledgements_share_the_limit_test() ->
    unvalidated(400, fun(Sock, S0) ->
        S1 = lists:foldl(
            fun(_, S) -> quic_connection:send_app_ack(owing_ack(S)) end, S0, lists:seq(1, 60)
        ),
        S2 = send_crypto(S1),
        ?assert(lists:sum([byte_size(D) || D <- recv_all(Sock)]) =< 1200),
        ?assert((S2#state.hs)#hs.amp_tx =< 1200)
    end).

%% A run of 1-RTT packets is counted packet by packet.
a_run_before_validation_stays_within_the_limit_test() ->
    unvalidated(1000, fun(Sock, S0) ->
        Packets = [binary:copy(<<N>>, 1200) || N <- lists:seq(1, 5)],
        Frames = lists:duplicate(5, ping),
        {_, Tracked, S1} = quic_connection:send_run(Packets, Frames, 0, S0, S0#state.socket_state),
        ?assertEqual(5, length(Tracked)),
        ?assertEqual(2, length(recv_all(Sock))),
        ?assertEqual(2400, (S1#state.hs)#hs.amp_tx),
        ?assertEqual(3, length((S1#state.mig)#mig.held))
    end).

%% A challenge is padded only as far as the client's address allows.
a_challenge_before_validation_fits_the_limit_test() ->
    unvalidated(100, fun(Sock, #state{remote_addr = Peer} = S0) ->
        S1 = quic_connection:send_path_challenge(Peer, <<1:64>>, <<"peer-cid">>, S0),
        [Challenge] = recv_all(Sock),
        ?assert(byte_size(Challenge) =< 300),
        ?assertEqual(byte_size(Challenge), (S1#state.hs)#hs.amp_tx)
    end).

%% A server with 1-RTT keys that got Size bytes from a client whose address is
%% not validated.
unvalidated(Size, Fun) ->
    with_peer(fun(Peer, Sock) ->
        #state{hs = Hs} = S = hs_sending(handshaking()),
        Fun(Sock, S#state{
            remote_addr = Peer,
            hs = Hs#hs{address_validated = false, amp_rx = Size, amp_tx = 0}
        })
    end).

owing_ack(#state{pn_app = PN} = S) ->
    S#state{pn_app = PN#pn_space{largest_recv = 3, ack_ranges = [{0, 3}]}}.

%% The client moves on to the preferred address before its new address is
%% validated. The server still sends to that one until the new path
%% validates (Section 9.6.2), under the same limit.
limit_outlasts_a_move_to_the_preferred_address_test() ->
    with_peer(fun(Peer, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        S0 = state(),
        {ok, Pool, _} = quic_cid:add_peer_cid(
            S0#state.cid_pool_state, 1, 0, <<"spare-ci">>, binary:copy(<<1>>, 16)
        ),
        S1 = recv(1, 100, Peer, S0#state{cid_pool_state = Pool}),
        #path_state{challenge_data = Challenge} = pending(S1),
        _ = recv_all(Sock),
        S2 = to_preferred(Via, ?SPOOFED, S1),
        ?assertEqual({Peer, Via}, {S2#state.remote_addr, (pending(S2))#path_state.via}),
        Room = quic_connection:amp_room(S2),
        ?assert(is_integer(Room) andalso Room =< 300),
        %% Probes from elsewhere do not push it out.
        Probed = lists:foldl(
            fun(N, S) ->
                Path = #path_state{remote_addr = {{127, 0, 0, 1}, 50000 + N}, status = validating},
                quic_connection:keep_probed_path(Path, quic_connection:alt_paths(S), S)
            end,
            S2,
            lists:seq(1, 10)
        ),
        ?assertEqual(Room, quic_connection:amp_room(Probed)),
        ?assert(length(quic_connection:alt_paths(Probed)) =< 5),
        S3 = quic_connection:send_frame({stream, 1, 0, binary:copy(<<"x">>, 1000), false}, S2),
        ?assertEqual([], recv_all(Sock)),
        %% More from there raises it, and what is sent uses it up.
        S4 = quic_connection:account_path_recv(Peer, undefined, 400, S3),
        ?assertMatch([D] when byte_size(D) > 1000, recv_all(Sock)),
        ?assert(quic_connection:amp_room(S4) < Room + 1200 - 1000),
        %% Its answer lifts it, and makes it the address to go back to.
        S5 = quic_connection:handle_path_response(Challenge, S4),
        ?assertEqual(infinity, quic_connection:amp_room(S5)),
        %% The first challenge was a short one: the path takes a full one.
        [#path_state{challenge_data = Full}] = [
            P
         || #path_state{remote_addr = A} = P <- quic_connection_test_support:alt_paths(S5),
            A =:= Peer
        ],
        S6 = quic_connection:handle_path_response(Full, S5),
        ?assertEqual(undefined, (S6#state.mig)#mig.validated_addr),
        ?assertEqual({Peer, infinity}, {S6#state.remote_addr, quic_connection:amp_room(S6)}),
        gen_udp:close(Via)
    end).

%% What was held for the address left is sealed under its CID, which must
%% not leave from another socket (Section 9.5).
held_datagrams_do_not_follow_to_the_preferred_address_test() ->
    with_peer(fun(Peer, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        S0 = state(),
        {ok, Pool, _} = quic_cid:add_peer_cid(
            S0#state.cid_pool_state, 1, 0, <<"spare-ci">>, binary:copy(<<1>>, 16)
        ),
        S1 = recv(1, 100, Peer, S0#state{cid_pool_state = Pool}),
        S2 = quic_connection:send_frame({stream, 1, 0, binary:copy(<<"x">>, 1000), false}, S1),
        ?assertMatch([_], (S2#state.mig)#mig.held),
        _ = recv_all(Sock),
        S3 = to_preferred(Via, Peer, S2),
        #path_state{challenge_data = Challenge} = pending(S3),
        S4 = answered_at(Via, Challenge, S3),
        ?assertEqual({<<"spare-ci">>, Via}, {S4#state.dcid, S4#state.socket}),
        ?assertEqual([], (S4#state.mig)#mig.held),
        Old = S2#state.dcid,
        ?assertEqual([], [D || <<_, C:8/binary, _/binary>> = D <- recv_all(Sock), C =:= Old]),
        %% Nothing is kept under the CID just retired.
        ?assertEqual(
            [],
            [
                P
             || #path_state{dcid = C} = P <- quic_connection_test_support:alt_paths(S4), C =:= Old
            ]
        ),
        gen_udp:close(Via)
    end).

%% RFC 9000 Section 5.1.2 applies to packets waiting for more credit too.
retire_before_release_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, with_open_stream(state())),
        _ = recv_all(Sock),
        S2 = quic_connection:send_frame({stream, 1, 0, binary:copy(<<"x">>, 1000), false}, S1),
        ?assertMatch([_], (S2#state.mig)#mig.held),
        Replace = {new_connection_id, 1, 1, <<"next-cid">>, crypto:strong_rand_bytes(16)},
        S3 = quic_connection:server_recv_pass([packet(2, Replace, 100, S2)], Peer, undefined, S2),
        ?assertEqual(<<"next-cid">>, S3#state.dcid),
        %% The held packet is gone and nothing waits behind it, so the
        %% retirement goes out at once, under the new ID.
        [<<_, "next-cid", _/binary>> = Retirement] = recv_all(Sock),
        ?assertEqual(
            [{retire_connection_id, 0}], reply_frames(Retirement, S3) -- [padding, padding]
        ),
        S4 = recv(3, 500, Peer, S3),
        ?assertEqual([], [
            {CID, byte_size(D)}
         || <<_, CID:8/binary, _/binary>> = D <- recv_all(Sock), CID =:= <<"peer-cid">>
        ]),
        %% What it carried is still tracked, and comes back under the new ID.
        {S5, Resent} = recovered(4, Peer, Sock, S4),
        ?assertMatch([_], stream_data(Resent, S5))
    end).

%% The same when the new address is validated in the meantime: the limit goes,
%% and the old ID does not come back with what it had held.
retire_before_validation_test() ->
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, 100, Peer, with_open_stream(state())),
        S2 = quic_connection:send_frame({stream, 1, 0, binary:copy(<<"x">>, 1000), false}, S1),
        Before = pending(S2),
        Replace = {new_connection_id, 1, 1, <<"next-cid">>, crypto:strong_rand_bytes(16)},
        S3 = quic_connection:server_recv_pass([packet(2, Replace, 100, S2)], Peer, undefined, S2),
        %% The packet that is dropped was never sent to the address.
        [Retirement] = [D || <<_, "next-cid", _/binary>> = D <- recv_all(Sock)],
        ?assertEqual(
            Before#path_state.bytes_sent + byte_size(Retirement),
            (pending(S3))#path_state.bytes_sent
        ),
        S4 = answer(answer(S3)),
        ?assertEqual(undefined, pending(S4)),
        Validated = recv_all(Sock),
        {S5, Resent} = recovered(4, Peer, Sock, S4),
        ?assertEqual([], [D || <<_, "peer-cid", _/binary>> = D <- Validated ++ Resent]),
        ?assertMatch([_], stream_data(Resent, S5))
    end).

%% Stream 1 is open, with 1000 bytes sent on it: lost data of a stream that is
%% gone would not be sent again.
with_open_stream(S) ->
    #state{streams = Streams} = quic_connection_test_support:state_with_send_stream(1, 1000, false),
    S#state{streams = Streams, max_data_remote = 1000000, data_sent = 1000}.

%% The client acknowledges the probes that follow a loss, which declares what
%% came before them lost (RFC 9002 Section 6.1.1).
recovered(PN, Peer, Sock, S0) ->
    Probe = fun(_, S) -> quic_connection:handle_pto_timeout(S#state{pto_space = app}) end,
    S1 = lists:foldl(Probe, S0, [1, 2, 3]),
    _ = recv_all(Sock),
    Last = (S1#state.pn_app)#pn_space.next_pn - 1,
    %% The last probe alone, with no range before it.
    Ack = packet(PN, {ack, [{Last, 0}], 0, undefined}, 1200, S1),
    S2 = quic_connection:flush_recv_pass(
        quic_connection:server_recv_pass([Ack], Peer, undefined, S1)
    ),
    {S2, recv_all(Sock)}.

%% The short challenge first, then the full one.
answer(S) ->
    quic_connection:handle_path_response((pending(S))#path_state.challenge_data, S).

stream_data(Packets, S) ->
    [
        Data
     || <<_, "next-cid", _/binary>> = P <- Packets,
        {stream, 1, 0, Data, _} <- reply_frames(P, S),
        Data =:= binary:copy(<<"x">>, 1000)
    ].

%% Packets already in the batch when the ID is retired leave before the
%% retirement does.
batched_packets_go_before_the_retirement_test() ->
    with_peer(fun(Peer, Sock) ->
        S0 = state(),
        {ok, Batch} = quic_socket:new_sender(S0#state.socket, #{
            backend => gen_udp, batching => #{enabled => true, max_packets => 64}
        }),
        S1 = S0#state{remote_addr = Peer, socket_state = Batch},
        S2 = quic_connection:send_frame({stream, 1, 0, <<"before">>, false}, S1),
        ?assertEqual([], recv_all(Sock)),
        Replace = {new_connection_id, 1, 1, <<"next-cid">>, crypto:strong_rand_bytes(16)},
        S3 = quic_connection:process_frame(app, Replace, S2),
        S4 = quic_connection:send_frame({stream, 1, 6, <<"after">>, false}, S3),
        _ = quic_connection:flush_socket_batch(S4),
        IDs = [CID || <<_, CID:8/binary, _/binary>> <- recv_all(Sock)],
        ?assertEqual([<<"peer-cid">>, <<"next-cid">>], lists:uniq(IDs))
    end).

%% Acknowledging a retirement cannot make an old ID usable again.
retire_ack_before_fallback_test() ->
    Other = {{127, 0, 0, 2}, 40007},
    S1 = quic_connection:maybe_handle_address_change(Other, 1200, with_spare_cid(state())),
    ?assertEqual(<<1:64>>, S1#state.dcid),
    S2 = quic_connection:process_frame(
        app, {new_connection_id, 2, 2, <<"next-cid">>, crypto:strong_rand_bytes(16)}, S1
    ),
    ?assertEqual(<<"next-cid">>, S2#state.dcid),
    S3 = quic_connection:prune_retired_peer_cids(
        [], [[{retire_connection_id, 0}, {retire_connection_id, 1}]], S2
    ),
    S4 = quic_connection:abandon_peer_validation(S3),
    ?assertEqual(?OLD, S4#state.remote_addr),
    ?assertEqual(<<"next-cid">>, S4#state.dcid).

%% The pending path already has a CID to answer with (Section 8.2.2).
preferred_probe_while_pending_test() ->
    with_peer(fun(Peer, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        S0 = with_spare_cid((state())#state{remote_addr = Peer}),
        S1 = moves_to(Via, Peer, S0),
        ?assertEqual(<<1:64>>, (pending(S1))#path_state.dcid),
        ?assertMatch([_ | _], [D || <<_, 1:64, _/binary>> = D <- recv_all(Sock)]),
        S2 = arrives_at(Via, 2, {path_challenge, <<2:64>>}, 1200, Peer, S1),
        ?assertEqual(<<1:64>>, (pending(S2))#path_state.dcid),
        Replies = [D || <<_, 1:64, _/binary>> = D <- recv_all(Sock)],
        gen_udp:close(Via),
        ?assertMatch([_], Replies),
        ?assert(lists:member({path_response, <<2:64>>}, reply_frames(hd(Replies), S2)))
    end).

%% The answer is all that changes: the validation goes on as it was, on the
%% same ID, with spare ones left alone and no second entry for the path. Then
%% it completes.
a_probe_does_not_disturb_the_pending_validation_test() ->
    on_preferred(fun(Peer, Via, _Sock, S1) ->
        #state{mig = Mig1, cid_pool_state = Pool} = S1,
        S2 = probe_via(2, 1200, Peer, Via, S1),
        #state{mig = Mig2} = S2,
        Same = fun(#path_state{} = P) -> P#path_state{bytes_sent = 0, bytes_received = 0} end,
        ?assertEqual(Same(pending(S1)), Same(pending(S2))),
        ?assertEqual(Mig1#mig.path_validation_token, Mig2#mig.path_validation_token),
        ?assertEqual({[], Pool}, {Mig2#mig.alt_paths, S2#state.cid_pool_state}),
        S3 = answered_at(Via, (pending(S2))#path_state.challenge_data, S2),
        ?assertEqual({Via, <<1:64>>}, {S3#state.socket, S3#state.dcid})
    end).

%% The answers draw on what the path has left of its limit (Section 8), and
%% stop there.
answers_stay_within_the_limit_of_the_pending_path_test() ->
    %% What goes out on this path, by its ID.
    Bytes = fun(Ds) -> lists:sum([byte_size(D) || <<_, 1:64, _/binary>> = D <- Ds]) end,
    on_preferred(fun(Peer, Via, Sock, S1) ->
        #path_state{bytes_received = Rx, bytes_sent = Tx} = pending(S1),
        Mig = S1#state.mig,
        Full = S1#state{
            mig = Mig#mig{pending_peer_validation = (pending(S1))#path_state{bytes_sent = 3 * Rx}}
        },
        S2 = probe_via(2, 60, Peer, Via, Full),
        Sent = Bytes(recv_all(Sock)),
        ?assert(Sent > 0),
        ?assert(Sent =< 3 * 60),
        ?assertEqual(3 * Rx + Sent, (pending(S2))#path_state.bytes_sent),
        S3 = probe_via(3, 1200, Peer, Via, S1),
        ?assertEqual(
            Tx + Bytes(recv_all(Sock)),
            (pending(S3))#path_state.bytes_sent
        )
    end).

%% The client uses one address on both sockets. A probe on the listening one
%% is about the path in use: it is answered under its ID, and not counted for
%% the path that is being validated.
a_probe_on_the_other_socket_is_not_the_pending_path_test() ->
    on_preferred(fun(Peer, Via, Sock, S1) ->
        S2 = probe_via(2, 1200, Peer, undefined, S1),
        ?assertMatch([<<_, "peer-cid", _/binary>>], recv_all(Sock)),
        ?assertEqual(pending(S1), pending(S2)),
        %% Nor the other way round.
        Mig = S2#state.mig,
        InUse = #path_state{remote_addr = Peer, status = validating, dcid = <<"peer-cid">>},
        S3 = probe_via(3, 1200, Peer, Via, S2#state{mig = Mig#mig{alt_paths = [InUse]}}),
        ?assertMatch([#path_state{bytes_sent = 0}], (S3#state.mig)#mig.alt_paths)
    end).

%% The client retires the ID of the path and leaves none for it: there is
%% nothing to answer with, not even the retired one, until it gives another.
a_pending_path_without_an_id_answers_once_it_has_one_test() ->
    on_preferred(fun(Peer, Via, Sock, S1) ->
        New = fun(N, S) ->
            quic_connection:process_frame(
                app, {new_connection_id, N, 2, <<N:64>>, crypto:strong_rand_bytes(16)}, S
            )
        end,
        S2 = quic_connection:prune_retired_peer_cids(
            [], [[{retire_connection_id, 0}, {retire_connection_id, 1}]], New(2, S1)
        ),
        _ = recv_all(Sock),
        S3 = probe_via(2, 1200, Peer, Via, S2),
        ?assertEqual([], recv_all(Sock)),
        _ = probe_via(3, 1200, Peer, Via, New(3, S3)),
        ?assertMatch([_], [D || <<_, 3:64, _/binary>> = D <- recv_all(Sock)])
    end).

%% Once the client has moved to the preferred address, a newer packet at the
%% address it left is dropped, as if it had not come (Section 9.6.2): it is
%% neither read nor acknowledged, and moves nothing. A delayed one is read.
only_delayed_packets_are_read_at_the_address_left_test() ->
    moved_to_preferred(fun(Peer, Via, Sock, S1) ->
        Elsewhere = {element(1, Peer), element(2, Peer) bxor 1},
        lists:foreach(
            fun(From) ->
                S2 = quic_connection:server_recv_pass(
                    [packet(6, {path_challenge, <<6:64>>}, 1200, S1), packet(7, ping, 1200, S1)],
                    From,
                    undefined,
                    S1
                ),
                ?assertEqual([], recv_all(Sock)),
                ?assertEqual({S1#state.pn_app, Peer, Via}, {
                    S2#state.pn_app, S2#state.remote_addr, S2#state.socket
                }),
                ?assertEqual(undefined, pending(S2)),
                ?assertEqual(S1#state.ack_elicited_count, S2#state.ack_elicited_count)
            end,
            [Peer, Elsewhere]
        ),
        S3 = quic_connection:server_recv_pass(
            [packet(3, ping, 1200, S1)], Peer, undefined, S1
        ),
        ?assertEqual({5, [3]}, {largest(S3), received_since(S1, S3)}),
        ?assertEqual({Peer, Via}, {S3#state.remote_addr, S3#state.socket})
    end).

%% In a batch each packet is taken for itself.
a_batch_at_the_address_left_keeps_the_delayed_packets_test() ->
    moved_to_preferred(fun(Peer, Via, _Sock, S1) ->
        Batch = [packet(PN, ping, 100, S1) || PN <- [2, 3, 6, 4, 7]],
        S2 = quic_connection:server_recv_pass(Batch, Peer, undefined, S1),
        ?assertEqual({5, [2, 3, 4]}, {largest(S2), received_since(S1, S2)}),
        %% As the NIF hands them over, already open.
        Opened = [{PN, 16#40, [ping]} || PN <- [2, 3, 6, 4, 7]],
        S3 = quic_connection:opened_run(Opened, S1#state{current_packet_via = undefined}),
        ?assertEqual({5, [2, 3, 4]}, {largest(S3), received_since(S1, S3)}),
        Newer = S1#state{current_packet_via = undefined},
        ?assertEqual(Newer, quic_connection:opened_run([{6, 16#40, [ping]}], Newer)),
        %% The same ones at the preferred address are all read.
        S4 = quic_connection:server_recv_pass(Batch, Peer, Via, S1),
        ?assertEqual({7, [2, 3, 4, 6, 7]}, {largest(S4), received_since(S1, S4)})
    end).

%% The packet dropped there was not received, so it can still come where it
%% belongs. Nothing is dropped while the client is on its way.
a_packet_dropped_at_the_address_left_is_not_a_duplicate_test() ->
    on_preferred(fun(Peer, Via, _Sock, S1) ->
        S2 = quic_connection:server_recv_pass([packet(2, ping, 100, S1)], Peer, undefined, S1),
        ?assertEqual(2, largest(S2)),
        ?assertNotEqual(Via, S2#state.socket)
    end),
    moved_to_preferred(fun(Peer, Via, _Sock, S1) ->
        Packet = packet(6, ping, 100, S1),
        S2 = quic_connection:server_recv_pass([Packet], Peer, undefined, S1),
        S3 = quic_connection:server_recv_pass([Packet], Peer, Via, S2),
        ?assertEqual({5, 6}, {largest(S2), largest(S3)})
    end).

%% As on_preferred/1, once the path there is validated and packet 5 has come.
moved_to_preferred(Fun) ->
    on_preferred(fun(Peer, Via, Sock, S1) ->
        S2 = answered_at(Via, (pending(S1))#path_state.challenge_data, S1),
        ?assertEqual(Via, S2#state.socket),
        S3 = arrives_at(Via, 5, ping, 100, Peer, S2),
        _ = recv_all(Sock),
        Fun(Peer, Via, Sock, S3)
    end).

largest(#state{pn_app = #pn_space{largest_recv = Largest}}) -> Largest.

received_since(Before, After) -> received_packets(After) -- received_packets(Before).

received_packets(#state{pn_app = #pn_space{ack_ranges = Ranges}}) ->
    lists:sort(lists:append([lists:seq(From, To) || {From, To} <- Ranges])).

%% A client that gave one spare ID and moves to the preferred address: Fun
%% gets its address, the server's socket there, and the state with that path
%% being validated and its challenge received.
on_preferred(Fun) ->
    with_peer(fun(Peer, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        S0 = with_spare_cid((state())#state{remote_addr = Peer}),
        S1 = moves_to(Via, Peer, S0),
        ?assertMatch(#path_state{via = Via, dcid = <<1:64>>}, pending(S1)),
        _ = recv_all(Sock),
        Fun(Peer, Via, Sock, S1),
        gen_udp:close(Via)
    end).

probe_via(PN, Size, Peer, Via, S) ->
    arrives_at(Via, PN, {path_challenge, <<PN:64>>}, Size, Peer, S).

%% The client probes the preferred address, then moves there (Section 9.6.2).
moves_to(Via, Peer, S) ->
    arrives_at(Via, 1, ping, 1200, Peer, probe_via(0, 1200, Peer, Via, S)).

%% The client sends to another ID of ours at the preferred address (Section
%% 9.5).
arrives_at(Via, PN, Frame, Size, Peer, #state{cfg = #conn_cfg{scid = SCID}} = S) ->
    OwnCID =
        case Via of
            undefined -> SCID;
            _ -> <<"own-cid1">>
        end,
    quic_connection:server_recv_pass([packet(PN, Frame, Size, OwnCID, S)], Peer, Via, S).

%% The client answers from there, under that ID.
answered_at(Via, Data, #state{mig = Mig} = S) ->
    quic_connection:handle_path_response(Data, S#state{
        current_packet_via = Via, mig = Mig#mig{pass_dcid = <<"own-cid1">>}
    }).

to_preferred(Via, Addr, #state{mig = Mig} = S) ->
    quic_connection:maybe_handle_address_change(
        {path, Via, Addr}, 1200, S#state{mig = Mig#mig{pass_dcid = <<"own-cid1">>}}
    ).

reply_frames(Packet, #state{dcid = DCID, app_keys = {_, ServerKeys}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = ServerKeys,
    Len = 1 + byte_size(DCID),
    <<Header:Len/binary, Encrypted/binary>> = Packet,
    {ok, _PN, _Header, Plain} =
        quic_aead:unprotect_short_packet(Cipher, Key, IV, HP, Header, Encrypted, undefined),
    {ok, Frames} = quic_frame:decode_all(Plain),
    Frames.

pending(State) -> quic_connection_test_support:pending_peer_path(State).

validated_connection_stays_put_without_a_path_to_validate_test() ->
    S = (handshaking())#state{app_keys = undefined},
    ?assertEqual(
        ?OLD, (quic_connection:challenge_handshake_peer(?SPOOFED, 1200, true, S))#state.remote_addr
    ).

send_crypto(State) ->
    Frame = {crypto, 0, binary:copy(<<"c">>, 1000)},
    quic_connection:send_handshake_packet(quic_frame:encode(Frame), [Frame], State).

hs_sending(#state{hs = Hs} = State) ->
    State#state{hs = Hs#hs{pn_handshake = #pn_space{next_pn = 0}}}.

hs_recv(PN, Size, From, State) ->
    quic_connection:handle_packet(From, packet(PN, ping, Size, State), State).

recv(PN, Size, From, State) ->
    quic_connection:server_recv_pass([packet(PN, ping, Size, State)], From, undefined, State).

probe(PN, Size, From, State) ->
    Packet = packet(PN, {path_challenge, <<PN:64>>}, Size, State),
    quic_connection:server_recv_pass([Packet], From, undefined, State).

%% Frame padded to Size bytes on the wire.
packet(PN, Frame, Size, #state{cfg = #conn_cfg{scid = SCID}} = State) ->
    packet(PN, Frame, Size, SCID, State).

packet(PN, Frame, Size, SCID, #state{app_keys = {ClientKeys, _}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = ClientKeys,
    Encoded = quic_frame:encode(Frame),
    Pad = Size - (1 + byte_size(SCID) + 1 + byte_size(Encoded) + 16),
    Payload = <<Encoded/binary, 0:(8 * Pad)>>,
    quic_aead:protect_short_packet(Cipher, Key, IV, HP, PN, 16#40, SCID, Payload).

recv_all(Sock) -> quic_connection_test_support:datagrams(Sock).

with_peer(Fun) ->
    {ok, Sock} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Sock),
    try
        Fun({{127, 0, 0, 1}, Port}, Sock)
    after
        gen_udp:close(Sock)
    end.

state() ->
    S0 = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    S0#state{
        remote_addr = ?OLD,
        owner = owner(),
        pmtu_state = quic_pmtu:new(),
        coalesce = false,
        hs = (S0#state.hs)#hs{tls_state = handshake_complete, address_validated = true}
    }.

with_spare_cid(S) ->
    quic_connection:process_frame(
        app, {new_connection_id, 1, 0, <<1:64>>, crypto:strong_rand_bytes(16)}, S
    ).

handshaking() ->
    #state{hs = Hs} = S = state(),
    S#state{hs = Hs#hs{pn_initial = #pn_space{}, pn_handshake = #pn_space{}}}.

%% Takes the path_changed notices, which would otherwise reach later tests.
owner() -> quic_connection_test_support:idle_owner().
