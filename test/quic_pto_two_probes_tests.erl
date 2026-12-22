%%% -*- erlang -*-
%%%
%%% RFC 9002 Section 6.2.4: when the PTO timer expires in the application
%%% data space, a sender sends two ack-eliciting packets, so one lost
%%% datagram or one lost ACK does not cost another, longer, PTO. Both are
%%% exempt from the congestion window (Section 7.5), and both count as one
%%% PTO expiry for the backoff.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_pto_two_probes_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(S, quic_connection_test_support).
-define(PKT, 1200).
%% Packets in flight when the timer expires, filling the window.
-define(FLIGHT, 10).
-define(DATA, {stream, 0, 0, <<"request">>, false}).

%%====================================================================
%% Application space
%%====================================================================

%% The first probe resends the oldest packet's frames, the second is a
%% PING in a packet of its own: two packets leave, not one.
app_pto_sends_two_probes_test() ->
    S0 = in_flight(),
    S1 = probe(S0),
    ?assertEqual(
        [[?DATA], [ping]],
        [strip(Frames) || {_PN, Frames} <- sent_since(?FLIGHT, S1)]
    ),
    ?assertEqual(2, probes_sent(S0, S1)).

%% Both are ack-eliciting, as Section 6.2.4 requires of every probe.
both_probes_are_ack_eliciting_test() ->
    S1 = probe(in_flight()),
    Probes = [P || {PN, P} <- sent_packets(S1), PN >= ?FLIGHT],
    ?assertEqual(2, length(Probes)),
    ?assert(lists:all(fun(#sent_packet{ack_eliciting = A}) -> A end, Probes)).

%% Section 7.5: neither waits for the window, and both are charged to it.
both_probes_go_past_the_window_test() ->
    S0 = in_flight(),
    CC0 = ?S:state_get(S0, cc_state),
    ?assertEqual(quic_cc:cwnd(CC0), quic_cc:bytes_in_flight(CC0)),
    S1 = probe(S0),
    CC1 = ?S:state_get(S1, cc_state),
    Sizes = [Size || {PN, #sent_packet{size = Size}} <- sent_packets(S1), PN >= ?FLIGHT],
    ?assertEqual(2, length(Sizes)),
    ?assertEqual(?FLIGHT * ?PKT + lists:sum(Sizes), quic_cc:bytes_in_flight(CC1)).

%% Two packets are one expiry: the next PTO backs off once, not twice.
the_pair_is_one_backoff_test() ->
    S0 = in_flight(),
    S1 = probe(S0),
    ?assertEqual(
        quic_loss:pto_count(?S:loss_state(S0)) + 1, quic_loss:pto_count(?S:loss_state(S1))
    ).

%% With nothing to resend, Section 6.2.4 asks for a PING "in a single
%% packet": there is no second.
pto_with_nothing_to_resend_sends_one_ping_test() ->
    S1 = probe(in_flight(ping)),
    ?assertEqual([[ping]], [strip(F) || {_PN, F} <- sent_since(?FLIGHT, S1)]).

%% "Up to two" datagrams: frames that no longer fit one packet, as after
%% the path MTU fell, take both, and no PING is added.
split_probe_is_not_followed_by_a_ping_test() ->
    Size = quic_connection:get_current_mtu(in_flight()) * 3 div 4,
    Frame = fun(Offset) -> {stream, 0, Offset, binary:copy(<<"x">>, Size), false} end,
    %% Room in the window, which the second half of a split probe waits for.
    CC = quic_cc:new(#{algorithm => newreno, initial_window => 10 * ?FLIGHT * ?PKT}),
    S1 = probe((in_flight([Frame(0), Frame(Size)]))#state{cc_state = CC}),
    Sent = [strip(Fs) || {_PN, Fs} <- sent_since(?FLIGHT, S1)],
    ?assertEqual([[Frame(0)], [Frame(Size)]], Sent).

%% 0-RTT packets can leave the application space with a PTO armed before
%% the 1-RTT keys exist. Neither probe is built then.
no_probe_without_1rtt_keys_test() ->
    S0 = (in_flight())#state{app_keys = undefined},
    S1 = probe(S0),
    ?assertEqual([], sent_since(?FLIGHT, S1)).

%% RFC 9000 Section 8.1: a server that has sent three times what it
%% received from an unvalidated address sends no second probe.
no_second_probe_over_the_amplification_limit_test() ->
    S0 = unvalidated_server(in_flight()),
    S1 = probe(S0),
    ?assertEqual(1, probes_sent(S0, S1)),
    %% Within budget, the second goes out.
    S2 = probe(?S:state_set(S0, amp_rx, 1000)),
    ?assertEqual(2, probes_sent(S0, S2)).

%%====================================================================
%% Handshake spaces
%%====================================================================

%% A Handshake PTO sends its Handshake probe and no 1-RTT packet: before
%% confirmation the peer may not have the keys to read one.
handshake_pto_sends_no_application_packet_test() ->
    S0 = ?S:state_set(
        ?S:state_sending(?S:state_with_keys(server)),
        address_validated,
        true
    ),
    S1 = quic_connection:send_handshake_packet(
        quic_frame:encode({crypto, 0, <<"finished">>}), [{crypto, 0, <<"finished">>}], S0
    ),
    HandshakePN = ?S:state_get(S1, handshake_next_pn),
    S2 = quic_connection:handle_pto_timeout(?S:state_set(S1, pto_space, handshake)),
    ?assertEqual(HandshakePN + 1, ?S:state_get(S2, handshake_next_pn)),
    ?assertEqual([], ?S:app_packets_sent(S2)).

%%====================================================================
%% Helpers
%%====================================================================

probe(State) ->
    quic_connection:handle_pto_timeout(?S:state_set(State, pto_space, app)).

in_flight() ->
    in_flight(?DATA).

%% ?FLIGHT packets of ?PKT bytes in flight, filling a window of that many
%% packets; the oldest carries OldestFrames.
in_flight(OldestFrame) when not is_list(OldestFrame) ->
    in_flight([OldestFrame]);
in_flight(OldestFrames) ->
    S0 = app_state(),
    Sent = erlang:monotonic_time(millisecond) - 100,
    L = lists:foldl(
        fun(PN, Acc) ->
            Frames =
                case PN of
                    0 -> OldestFrames;
                    _ -> [ping]
                end,
            quic_loss:on_packet_sent(app, Acc, PN, ?PKT, true, Frames, Sent)
        end,
        S0#state.loss_state,
        lists:seq(0, ?FLIGHT - 1)
    ),
    CC0 = quic_cc:new(#{algorithm => newreno, initial_window => ?FLIGHT * ?PKT}),
    CC = lists:foldl(
        fun(_, Acc) -> quic_cc:on_packet_sent(Acc, ?PKT) end, CC0, lists:seq(1, ?FLIGHT)
    ),
    S0#state{
        loss_state = L,
        cc_state = CC,
        pn_app = (S0#state.pn_app)#pn_space{next_pn = ?FLIGHT}
    }.

%% A connected client with stream 0 open, coalescing and pacing off.
app_state() ->
    S = ?S:state_for_admission(0, 0, 1000000, 1000000),
    S#state{
        loss_state = quic_loss:on_handshake_confirmed(quic_loss:new()),
        owner = self(),
        transport_params = #{},
        max_data_local = 1000000,
        last_activity = erlang:monotonic_time(millisecond)
    }.

%% A server whose peer address is not validated and whose budget is spent.
unvalidated_server(State) ->
    HS = State#state.hs,
    State#state{
        cfg = (State#state.cfg)#conn_cfg{role = server},
        hs = HS#hs{address_validated = false, amp_rx = 100, amp_tx = 300}
    }.

probes_sent(Before, After) ->
    length(sent_packets(After)) - length(sent_packets(Before)).

sent_packets(#state{loss_state = L}) ->
    lists:sort(maps:to_list(quic_loss:sent_packets(app, L))).

sent_since(From, State) ->
    [{PN, Frames} || {PN, #sent_packet{frames = Frames}} <- sent_packets(State), PN >= From].

strip(Frames) ->
    [F || F <- Frames, F =/= immediate_ack, element(1, frame_name(F)) =/= ack].

frame_name(F) when is_atom(F) -> {F};
frame_name(F) -> F.
