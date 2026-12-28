%%% -*- erlang -*-
%%%
%%% An apparent migration makes the server challenge the path it was on
%%% (RFC 9000 Section 9.3.3). That challenge is not sent to one address
%%% more often than a probe is resent (Section 8.2.1). It is sent even
%%% when the congestion window is full and counts as in flight, and each
%%% new address is still challenged at once.

-module(quic_old_path_challenge_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(OLD, {{127, 0, 0, 1}, 43200}).
-define(NEW(N), {{127, 0, 0, 1}, 43200 + N}).

address_changes_draw_one_old_path_challenge_test() ->
    S0 = state(),
    S1 = recv(1, ?NEW(1), S0),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    ?assertEqual(2, sent(S0, S1)),
    S = lists:foldl(fun(N, Acc) -> recv(N, ?NEW(N), Acc) end, S1, lists:seq(2, 20)),
    ?assertEqual(19, sent(S1, S)),
    ?assertMatch(
        #path_state{remote_addr = ?OLD, challenge_data = Data},
        quic_connection_test_support:old_path(S)
    ),
    ?assertMatch(
        #path_state{remote_addr = ?NEW(20), status = validating, challenge_count = 1},
        quic_connection_test_support:pending_peer_path(S)
    ),
    ?assertEqual(?NEW(20), S#state.remote_addr).

second_rebinding_is_challenged_at_once_test() ->
    S1 = recv(1, ?NEW(1), state()),
    S2 = recv(2, ?NEW(2), S1),
    ?assertEqual(1, sent(S1, S2)),
    #path_state{remote_addr = ?NEW(2), challenge_data = Data} =
        quic_connection_test_support:pending_peer_path(S2),
    S3 = quic_connection:handle_path_response(Data, S2),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S3)),
    ?assertEqual(?NEW(2), S3#state.remote_addr),
    %% The path just validated is the old one of the next change.
    S4 = recv(3, ?NEW(3), S3),
    ?assertEqual(2, sent(S3, S4)),
    ?assertMatch(#path_state{remote_addr = ?NEW(2)}, quic_connection_test_support:old_path(S4)).

old_path_is_challenged_again_after_the_interval_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    S2 = quic_connection_test_support:age_old_path_probe(60000, S1),
    S3 = recv(2, ?NEW(2), S2),
    ?assertEqual(2, sent(S2, S3)),
    #path_state{challenge_data = Later} = quic_connection_test_support:old_path(S3),
    ?assertNotEqual(Data, Later).

answer_to_the_standing_challenge_counts_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    S2 = recv(2, ?NEW(2), S1),
    S3 = quic_connection:handle_path_response(Data, S2),
    ?assertMatch(#path_state{status = validated}, quic_connection_test_support:old_path(S3)).

%% RFC 9000 Section 9.3.3: a later migration starts the process again.
answered_old_path_is_challenged_again_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    S2 = quic_connection:handle_path_response(Data, S1),
    S3 = recv(2, ?OLD, S2),
    ?assertEqual(?OLD, S3#state.remote_addr),
    S4 = recv(3, ?NEW(2), S3),
    ?assertEqual(2, sent(S3, S4)),
    #path_state{status = validating, challenge_data = Later} =
        quic_connection_test_support:old_path(S4),
    ?assertNotEqual(Data, Later).

answered_old_path_is_challenged_again_without_moving_back_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    S2 = recv(2, ?NEW(2), quic_connection:handle_path_response(Data, S1)),
    ?assertMatch(
        #path_state{remote_addr = ?OLD, status = validating, challenge_count = 1},
        quic_connection_test_support:old_path(S2)
    ),
    ?assert(quic_cc:bytes_in_flight(S2#state.cc_state) >= 2400).

%% A->B->A->C: the challenge sent to A before the move to B is not
%% the one that stands when the peer leaves A again. The one sent to B on
%% the way back is for another address, and its validation has ended too.
completed_migration_leaves_no_standing_challenge_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = ToOld} = quic_connection_test_support:old_path(S1),
    S2 = validate(S1),
    ?assertEqual(undefined, (S2#state.mig)#mig.old_path_probe),
    S3 = validate(recv(2, ?OLD, S2)),
    ?assertEqual(?OLD, S3#state.remote_addr),
    ?assertEqual(undefined, (S3#state.mig)#mig.old_path_probe),
    S4 = recv(3, ?NEW(2), S3),
    ?assertEqual(2, sent(S3, S4)),
    #path_state{remote_addr = ?OLD, challenge_count = 1, challenge_data = Later} =
        quic_connection_test_support:old_path(S4),
    ?assertNotEqual(ToOld, Later).

%% The peer's packet from the old address overtook its PATH_RESPONSE.
late_answer_ends_the_standing_challenge_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    S2 = quic_connection:handle_path_response(Data, recv(2, ?OLD, S1)),
    S3 = recv(3, ?NEW(2), S2),
    ?assertEqual(2, sent(S2, S3)),
    #path_state{challenge_data = Later} = quic_connection_test_support:old_path(S3),
    ?assertNotEqual(Data, Later).

%% Moving back on a packet alone leaves the challenge unanswered.
unanswered_challenge_stands_after_moving_back_test() ->
    S1 = recv(1, ?NEW(1), state()),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    S2 = recv(2, ?OLD, S1),
    S3 = recv(3, ?NEW(2), S2),
    ?assertEqual(1, sent(S2, S3)),
    ?assertMatch(
        #path_state{challenge_data = Data}, quic_connection_test_support:old_path(S3)
    ).

old_path_challenge_is_in_flight_test() ->
    S0 = state(),
    S1 = recv(1, ?NEW(1), S0),
    ?assertEqual(0, quic_cc:bytes_in_flight(S0#state.cc_state)),
    ?assert(quic_cc:bytes_in_flight(S1#state.cc_state) >= 1200).

%% RFC 9000 Section 9.3.3: validating the old path is a MUST, and once
%% the new path is validated there is no later attempt.
full_window_does_not_stop_the_old_path_challenge_test() ->
    {Old, OldAddr} = peer_socket(),
    {New, NewAddr} = peer_socket(),
    Full = full_window((state())#state{remote_addr = OldAddr}),
    #state{cc_state = CC} = Full,
    ?assertNot(quic_cc:can_send(CC, 1200)),
    S1 = recv(1, NewAddr, Full),
    S2 = validate(S1),
    ?assertEqual(NewAddr, S2#state.remote_addr),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S2)),
    ?assertEqual(undefined, quic_connection_test_support:old_path(S2)),
    {ok, {_, _, ToOld}} = gen_udp:recv(Old, 0, 2000),
    ?assert(byte_size(ToOld) >= 1200),
    #path_state{challenge_data = Data} = quic_connection_test_support:old_path(S1),
    ?assertMatch([{path_challenge, Data} | _], frames(ToOld, S1)),
    ?assertEqual(
        quic_cc:bytes_in_flight(CC) + byte_size(ToOld), quic_cc:bytes_in_flight(S1#state.cc_state)
    ),
    ok = gen_udp:close(Old),
    ok = gen_udp:close(New).

%% Nor do control frames that wait for the window.
held_control_frames_do_not_stop_the_old_path_challenge_test() ->
    Full = (full_window(state()))#state{ctrl_queue = {1, queue:from_list([ping])}},
    S1 = recv(1, ?NEW(1), Full),
    ?assertEqual(2, sent(Full, S1)),
    ?assertMatch(#path_state{challenge_count = 1}, quic_connection_test_support:old_path(S1)),
    ?assertMatch({1, _}, S1#state.ctrl_queue).

full_window_keeps_one_old_path_challenge_per_interval_test() ->
    Full = full_window(state()),
    S1 = recv(1, ?NEW(1), Full),
    ?assertEqual(2, sent(Full, S1)),
    S = lists:foldl(fun(N, Acc) -> recv(N, ?NEW(N), Acc) end, S1, lists:seq(2, 20)),
    ?assertEqual(19, sent(S1, S)),
    ?assertEqual(S1#state.cc_state, S#state.cc_state),
    {keep_state, Retried} = quic_connection:handle_path_validation_timeout(S),
    ?assertEqual(1, sent(S, Retried)),
    ?assertEqual(S#state.cc_state, Retried#state.cc_state).

%% The anti-amplification limit of the handshake still holds it back.
amplification_limit_stops_the_old_path_challenge_test() ->
    #state{hs = HS} = S0 = state(),
    Unvalidated = S0#state{hs = HS#hs{address_validated = false, amp_rx = 399, amp_tx = 0}},
    S1 = probe(Unvalidated),
    ?assertEqual(0, sent(Unvalidated, S1)),
    ?assertMatch(#path_state{challenge_count = 0}, quic_connection_test_support:old_path(S1)),
    Allowed = S0#state{hs = HS#hs{address_validated = false, amp_rx = 400, amp_tx = 0}},
    S2 = probe(Allowed),
    ?assertEqual(1, sent(Allowed, S2)),
    ?assertEqual(1200, (S2#state.hs)#hs.amp_tx).

%% A send that failed is made up for by the retry timer.
challenge_sent_from_the_retry_timer_arms_the_pto_test() ->
    #state{loss_state = Loss, socket = Socket} = S0 = state(),
    ok = gen_udp:close(Socket),
    #state{mig = #mig{path_validation_token = Token}} =
        S1 = recv(1, ?NEW(1), S0#state{loss_state = quic_loss:on_handshake_confirmed(Loss)}),
    ?assertMatch(#path_state{challenge_count = 0}, quic_connection_test_support:old_path(S1)),
    {ok, Open} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    {keep_state, S2} = quic_connection:connected(
        info, {path_validation_timeout, Token}, S1#state{socket = Open}
    ),
    ?assertMatch(#path_state{challenge_count = 1}, quic_connection_test_support:old_path(S2)),
    ?assertNotEqual(undefined, quic_connection_test_support:state_get(S2, pto_timer)),
    _ = erlang:cancel_timer(quic_connection_test_support:state_get(S2, pto_timer)),
    ok = gen_udp:close(Open).

unsent_old_path_challenge_is_not_marked_sent_test() ->
    S0 = state(),
    ok = gen_udp:close(S0#state.socket),
    S1 = recv(1, ?NEW(1), S0),
    ?assertMatch(#path_state{challenge_count = 0}, quic_connection_test_support:old_path(S1)),
    ?assertEqual(0, quic_cc:bytes_in_flight(S1#state.cc_state)).

%% In a NAT rebinding the old address is gone and its challenge is lost.
lost_old_path_challenge_is_no_congestion_event_test() ->
    #state{cc_state = CC, loss_state = L0, pn_app = #pn_space{next_pn = PN}} =
        recv(1, ?NEW(1), state()),
    Now = erlang:monotonic_time(millisecond),
    L1 = lists:foldl(
        fun(N, L) -> quic_loss:on_packet_sent(app, L, N, 100, true, [ping], Now) end,
        L0,
        lists:seq(PN, PN + 2)
    ),
    {L2, _Acked, Lost, _} = quic_loss:on_ack_received(app, L1, {ack, PN + 2, 0, 2, []}, Now + 1),
    ?assertMatch([#sent_packet{in_flight = true, size = Size}] when Size >= 1200, Lost),
    [#sent_packet{size = LostBytes, time_sent = SentAt}] = Lost,
    {CC1, false} = quic_connection:cc_after_loss(app, CC, LostBytes, SentAt, Lost, L2),
    ?assertEqual(quic_cc:cwnd(CC), quic_cc:cwnd(CC1)),
    ?assertEqual(0, quic_cc:bytes_in_flight(CC1)).

%% Its acknowledgement says nothing about the path the window describes.
acknowledged_old_path_challenge_does_not_grow_the_window_test() ->
    #state{cc_state = CC0} = S0 = state(),
    #state{cc_state = CC, loss_state = L0, pn_app = #pn_space{next_pn = Next}} =
        recv(1, ?NEW(1), S0),
    Now = erlang:monotonic_time(millisecond),
    {L1, [#sent_packet{size = Size, time_sent = SentAt}] = Acked, _, _} =
        quic_loss:on_ack_received(app, L0, {ack, Next - 1, 0, 0, []}, Now + 1),
    CC1 = quic_connection:cc_after_ack(CC, Size, SentAt, true, Acked, app, L1),
    ?assertEqual(quic_cc:cwnd(CC0), quic_cc:cwnd(CC1)),
    ?assertEqual(0, quic_cc:bytes_in_flight(CC1)),
    Data = [P#sent_packet{frames = [ping]} || P <- Acked],
    CC2 = quic_connection:cc_after_ack(CC, Size, SentAt, true, Data, app, L1),
    ?assert(quic_cc:cwnd(CC2) > quic_cc:cwnd(CC0)).

lost_old_path_challenge_is_no_black_hole_strike_test() ->
    #state{pmtu_state = PMTU} = S0 = state(),
    Done = S0#state{pmtu_state = PMTU#pmtu_state{state = search_complete, current_mtu = 1280}},
    Lost = #sent_packet{pn = 1, size = 1200, frames = [{path_challenge, <<1:64>>}, padding]},
    S1 = quic_connection:handle_pmtu_loss_event([Lost], Done),
    ?assertNot(quic_pmtu:has_black_hole_strikes(S1#state.pmtu_state)),
    S2 = quic_connection:handle_pmtu_loss_event([Lost#sent_packet{frames = [ping]}], Done),
    ?assert(quic_pmtu:has_black_hole_strikes(S2#state.pmtu_state)),
    S3 = quic_connection:handle_pmtu_ack_event([Lost], S2),
    ?assert(quic_pmtu:has_black_hole_strikes(S3#state.pmtu_state)),
    S4 = quic_connection:handle_pmtu_ack_event([Lost#sent_packet{frames = [ping]}], S2),
    ?assertNot(quic_pmtu:has_black_hole_strikes(S4#state.pmtu_state)).

full_window(#state{cc_state = CC} = State) ->
    State#state{cc_state = quic_cc:on_packet_sent(CC, quic_cc:cwnd(CC))}.

peer_socket() ->
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Addr} = inet:sockname(Socket),
    {Socket, Addr}.

%% The frames of a 1-RTT packet the server sent.
frames(Packet, #state{dcid = DCID, app_keys = {_, ServerKeys}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = ServerKeys,
    Len = 1 + byte_size(DCID),
    <<Header:Len/binary, Encrypted/binary>> = Packet,
    {ok, _PN, _Header, Plain} =
        quic_aead:unprotect_short_packet(Cipher, Key, IV, HP, Header, Encrypted, undefined),
    {ok, Frames} = quic_frame:decode_all(Plain),
    Frames.

probe(#state{mig = Mig, dcid = DCID} = State) ->
    Path = #path_state{
        remote_addr = ?OLD, status = validating, challenge_data = <<1:64>>, dcid = DCID
    },
    quic_connection:probe_old_path(State#state{mig = Mig#mig{old_path_validation = Path}}).

validate(State) ->
    #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(State),
    quic_connection:handle_path_response(Data, State).

%% Packets sent between two states; each is a datagram of its own here.
sent(Before, After) ->
    quic_connection_test_support:next_app_pn(After) -
        quic_connection_test_support:next_app_pn(Before).

recv(PN, From, State) ->
    quic_connection:server_recv_pass([packet(PN, 500, State)], From, undefined, State).

packet(PN, Size, #state{app_keys = {ClientKeys, _}, cfg = #conn_cfg{scid = SCID}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = ClientKeys,
    Pad = Size - (1 + byte_size(SCID) + 1 + 1 + 16),
    Payload = <<(quic_frame:encode(ping))/binary, 0:(8 * Pad)>>,
    quic_aead:protect_short_packet(Cipher, Key, IV, HP, PN, 16#40, SCID, Payload).

state() ->
    S0 = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    S0#state{
        remote_addr = ?OLD,
        owner = owner(),
        pmtu_state = quic_pmtu:new(),
        coalesce = false,
        cfg = (S0#state.cfg)#conn_cfg{pacing_enabled = false},
        hs = (S0#state.hs)#hs{tls_state = handshake_complete, address_validated = true}
    }.

%% Takes the path_changed notices, which would otherwise reach later tests.
owner() ->
    spawn(fun() ->
        receive
        after 10000 -> ok
        end
    end).
