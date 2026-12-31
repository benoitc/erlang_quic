%%% -*- erlang -*-
%%%
%%% The PATH_CHALLENGE frames of a received packet are answered, and one
%%% received packet draws at most one answer however many it carries
%%% (RFC 9000 Sections 8.2.1 and 8.2.2). An excess of them is dropped
%%% (Section 21.9 and erratum 8875).

-module(quic_path_challenge_answer_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

on_the_current_path_test() ->
    with_peer(fun(Peer, Sock) ->
        S = (state())#state{remote_addr = Peer},
        _ = recv(1, challenges(128), Peer, S),
        ?assertMatch([D] when byte_size(D) >= 1200, recv_all(Sock))
    end).

on_a_new_path_test() ->
    with_peer(fun(Peer, Sock) ->
        S = quic_connection:process_frame(
            app, {new_connection_id, 1, 0, <<1:64>>, crypto:strong_rand_bytes(16)}, state()
        ),
        _ = recv(1, challenges(128), Peer, S),
        ?assertMatch([_], recv_all(Sock))
    end).

one_answer_per_packet_test() ->
    with_peer(fun(Peer, Sock) ->
        S0 = (state())#state{remote_addr = Peer},
        S1 = recv(1, challenges(2), Peer, S0),
        _ = recv(2, challenges(2), Peer, S1),
        ?assertMatch([_, _], recv_all(Sock))
    end).

every_challenge_of_a_packet_is_answered_test() ->
    with_peer(fun(Peer, Sock) ->
        S0 = (state())#state{remote_addr = Peer},
        S1 = recv(1, challenges(3), Peer, S0),
        ?assertMatch([_], recv_all(Sock)),
        ?assertEqual(
            [[{path_response, <<I:64>>} || I <- [1, 2, 3]]],
            [
                Fs
             || #sent_packet{frames = Fs} <- maps:values(
                    quic_loss:sent_packets(app, S1#state.loss_state)
                ),
                lists:keymember(path_response, 1, Fs)
            ]
        )
    end).

%% At most 64 challenges of one packet are answered (MAX_PATH_RESPONSES).
answers_are_bounded_test_() ->
    [
        {integer_to_list(N), fun() ->
            with_peer(fun(Peer, Sock) ->
                S = recv(1, challenges(N), Peer, (state())#state{remote_addr = Peer}),
                ?assertMatch([_], recv_all(Sock)),
                ?assertEqual([[{path_response, <<I:64>>} || I <- lists:seq(1, 64)]], answers(S))
            end)
        end}
     || N <- [64, 65]
    ].

%% The excess is not kept to be cut later, whatever the size of the packet, and
%% the next packet is answered as usual.
an_excess_is_not_kept_test() ->
    Most = lists:foldl(
        fun(I, S) ->
            Next = quic_connection:process_frame(app, {path_challenge, <<I:64>>}, S),
            ?assert(length(Next#state.path_challenges) =< 64),
            Next
        end,
        state(),
        lists:seq(1, 5000)
    ),
    ?assertEqual([<<I:64>> || I <- lists:seq(64, 1, -1)], Most#state.path_challenges),
    with_peer(fun(Peer, Sock) ->
        S1 = recv(1, challenges(130), Peer, (state())#state{remote_addr = Peer}),
        ?assertMatch([_], recv_all(Sock)),
        S2 = recv(2, challenges(1), Peer, S1),
        ?assertMatch([_], recv_all(Sock)),
        ?assertEqual({undefined, []}, {S2#state.close_reason, S2#state.path_challenges})
    end).

%% With the congestion window full no more than the two latest answers wait,
%% however many packets ask (Section 8.2.2 lets them wait for the window).
few_answers_wait_for_the_window_test() ->
    with_peer(fun(Peer, Sock) ->
        #state{cc_state = CC} = S0 = state(),
        Full = S0#state{remote_addr = Peer, cc_state = quic_cc:on_packet_sent(CC, 10000000)},
        #state{ctrl_queue = {Held, _}} = lists:foldl(
            fun(PN, S) -> recv(PN, challenges(70), Peer, S) end, Full, lists:seq(1, 50)
        ),
        ?assertEqual([], [D || D <- recv_all(Sock), byte_size(D) >= 1200]),
        ?assertEqual(2, Held)
    end).

answers(S) ->
    [
        Fs
     || #sent_packet{frames = Fs} <- maps:values(quic_loss:sent_packets(app, S#state.loss_state)),
        lists:keymember(path_response, 1, Fs)
    ].

%% A packet whose frames close the connection gets no answer.
no_answer_from_a_closing_connection_test() ->
    with_peer(fun(Peer, Sock) ->
        S = (state())#state{remote_addr = Peer},
        Close = {connection_close, transport, 0, 0, <<>>},
        _ = recv(1, challenges(1) ++ [Close], Peer, S),
        ?assertEqual([], [D || D <- recv_all(Sock), byte_size(D) >= 1200])
    end).

challenges(N) ->
    [{path_challenge, <<I:64>>} || I <- lists:seq(1, N)].

recv(PN, Frames, From, State) ->
    quic_connection:server_recv_pass([packet(PN, Frames, State)], From, undefined, State).

packet(PN, Frames, #state{app_keys = {ClientKeys, _}, cfg = #conn_cfg{scid = SCID}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = ClientKeys,
    Payload = iolist_to_binary([quic_frame:encode(F) || F <- Frames]),
    quic_aead:protect_short_packet(Cipher, Key, IV, HP, PN, 16#40, SCID, Payload).

recv_all(Sock) ->
    receive
        {udp, Sock, _, _, D} -> [D | recv_all(Sock)]
    after 100 -> []
    end.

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
        remote_addr = {{127, 0, 0, 1}, 9},
        owner = spawn(fun() ->
            receive
            after 10000 -> ok
            end
        end),
        pmtu_state = quic_pmtu:new(),
        coalesce = false,
        hs = (S0#state.hs)#hs{tls_state = handshake_complete, address_validated = true}
    }.
