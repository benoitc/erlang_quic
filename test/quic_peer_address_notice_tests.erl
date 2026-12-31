%%% -*- erlang -*-
%%%
%%% With `notify_peer_address => true' the owner is told each time the
%%% address the peer is sent to changes (RFC 9000 Section 9.3): before
%%% the data that came from there, and again when the address does not
%%% validate (Section 9.3.2).

-module(quic_peer_address_notice_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(WINDOW, (1024 * 1024)).
-define(OLD, {{127, 0, 0, 1}, 40000}).
-define(A, {{127, 0, 0, 1}, 40001}).
-define(B, {{127, 0, 0, 1}, 40002}).
-define(FAR, {{127, 0, 0, 9}, 40001}).

%%====================================================================
%% A move
%%====================================================================

address_precedes_the_data_test() ->
    S = recv(6, ?A, [data(0, <<"hi">>, true)], start()),
    ?assertEqual(?A, S#state.remote_addr),
    ?assertEqual(
        [
            {stream_opened, 0},
            {peer_address_changed, ?OLD, ?A},
            {stream_data, 0, <<"hi">>, true}
        ],
        events()
    ).

%% Data of the old address that was still being merged goes first.
address_precedes_the_data_with_coalescing_test() ->
    S0 = start(),
    S1 = S0#state{cfg = (S0#state.cfg)#conn_cfg{delivery_coalescing = true}},
    S2 = recv(6, ?OLD, [data(0, <<"old">>, false)], S1),
    S3 = recv(7, ?A, [data(0, 3, <<"new">>, false), data(4, <<"b">>, true)], S2),
    _ = quic_connection:flush_recv_pass(S3),
    ?assertEqual(
        [
            {stream_data, 0, <<"old">>, false},
            {peer_address_changed, ?OLD, ?A},
            {stream_data, 0, <<"new">>, false},
            {stream_data, 4, <<"b">>, true}
        ],
        [E || E <- events(), element(1, E) =/= stream_opened]
    ).

%% A run of stream packets is delivered as one train.
address_precedes_a_train_test() ->
    S1 = recv(6, ?OLD, [data(0, <<"0">>, false)], start()),
    _ = events(),
    Packets = [
        packet(PN, [data(0, PN - 6, <<(PN + $0)>>, false)], S1)
     || PN <- lists:seq(7, 12)
    ],
    _ = quic_connection:server_recv_pass(Packets, ?A, undefined, S1),
    [{peer_address_changed, ?OLD, ?A} | Data] = events(),
    ?assertEqual(
        <<"789:;<">>, iolist_to_binary([D || {stream_data, 0, D, false} <- Data])
    ).

%% What a peer sends in one pass keeps its order.
events_of_the_pass_keep_their_order_test() ->
    S1 = recv(6, ?OLD, [data(0, <<"a">>, false), data(4, <<"b">>, false)], start()),
    _ = events(),
    Frames = [
        data(0, 1, <<"c">>, false),
        {reset_stream, 0, 7, 2},
        data(4, 1, <<"d">>, true),
        {stop_sending, 4, 9}
    ],
    _ = recv(7, ?A, Frames, S1),
    ?assertEqual(
        [
            {peer_address_changed, ?OLD, ?A},
            {stream_data, 0, <<"c">>, false},
            {stream_reset, 0, 7},
            {stream_data, 4, <<"d">>, true},
            {stop_sending, 4, 9}
        ],
        events()
    ).

another_ip_sends_both_events_test() ->
    S1 = recv(6, ?FAR, [ping], with_spare_cid(start())),
    ?assertEqual([{peer_address_changed, ?OLD, ?FAR}], events()),
    S2 = answer(7, S1),
    ?assertEqual(idle, (S2#state.mig)#mig.migration_state),
    ?assertMatch([{path_changed, _, ?FAR}], events()).

%% Until the path is validated. So little was received that the first
%% challenge is a short one, which validates the address and not the path
%% (Section 8.2.1), where the system sends to that address at all.
answer(PN, State) ->
    case quic_connection_test_support:pending_peer_path(State) of
        undefined ->
            State;
        #path_state{challenge_data = Challenge} ->
            Frames = [{path_response, Challenge} | lists:duplicate(1100, padding)],
            answer(PN + 1, recv(PN, ?FAR, Frames, State))
    end.

%%====================================================================
%% No move, no notice
%%====================================================================

probing_packet_is_not_a_move_test() ->
    S = recv(6, ?A, [{path_challenge, <<1:64>>}], start()),
    ?assertEqual(?OLD, S#state.remote_addr),
    ?assertEqual([], events()).

%% The data still arrives, from an address the peer has left.
reordered_packet_is_not_a_move_test() ->
    S1 = recv(8, ?A, [ping], start()),
    ?assertEqual([{peer_address_changed, ?OLD, ?A}], events()),
    S2 = recv(7, ?OLD, [data(0, <<"late">>, true)], S1),
    ?assertEqual(?A, S2#state.remote_addr),
    ?assertEqual([{stream_opened, 0}, {stream_data, 0, <<"late">>, true}], events()).

off_by_default_test() ->
    S0 = state(),
    ?assertEqual(false, (S0#state.cfg)#conn_cfg.notify_peer_address),
    S = recv(6, ?A, [data(0, <<"hi">>, true)], recv(5, ?OLD, [ping], S0)),
    ?assertEqual(?A, S#state.remote_addr),
    ?assertEqual([{stream_opened, 0}, {stream_data, 0, <<"hi">>, true}], events()).

%%====================================================================
%% Validation
%%====================================================================

rollback_is_told_test() ->
    S1 = recv(6, ?A, [ping], start()),
    ?assertEqual([{peer_address_changed, ?OLD, ?A}], events()),
    S2 = give_up(S1),
    ?assertEqual(?OLD, S2#state.remote_addr),
    ?assertEqual([{peer_address_changed, ?A, ?OLD}], events()).

%% The peer never went back to the first address in between.
second_move_during_validation_is_one_notice_test() ->
    S1 = recv(6, ?A, [ping], start()),
    _ = events(),
    _ = recv(7, ?B, [ping], S1),
    ?assertEqual([{peer_address_changed, ?A, ?B}], events()).

%%====================================================================
%% An owner that does not keep up
%%====================================================================

slow_owner_test_() ->
    %% In a process of their own: what other tests left in this one's
    %% mailbox would count.
    [
        {spawn, fun told_the_latest_when_caught_up/0},
        {spawn, fun not_told_of_a_round_trip/0},
        {spawn, fun told_before_the_next_data/0},
        {spawn, fun no_path_changed_while_behind/0}
    ].

%% Every packet can come from a new port: a slow owner gets one notice
%% when it has caught up, of where the peer is by then.
told_the_latest_when_caught_up() ->
    S0 = start(),
    S1 = S0#state{cfg = (S0#state.cfg)#conn_cfg{max_owner_queue = 50}},
    [self() ! filler || _ <- lists:seq(1, 100)],
    S2 = lists:foldl(
        fun(PN, S) -> recv(PN, {{127, 0, 0, 1}, 41000 + PN}, [ping], S) end,
        S1,
        lists:seq(6, 105)
    ),
    ?assertEqual([], events()),
    Timer = S2#state.credit_timer,
    ?assert(is_reference(Timer)),
    drop_fillers(),
    {keep_state, S3} = quic_connection:handle_common_event(
        info, {timeout, Timer, credit_retry}, connected, S2
    ),
    ?assertEqual([{peer_address_changed, ?OLD, {{127, 0, 0, 1}, 41105}}], events()),
    ?assertEqual(undefined, (S3#state.mig)#mig.untold_addr).

%% A validated move is only reported to an owner that keeps up.
no_path_changed_while_behind() ->
    S0 = state(),
    S1 = (recv(5, ?OLD, [ping], with_spare_cid(S0)))#state{
        cfg = (S0#state.cfg)#conn_cfg{max_owner_queue = 50}
    },
    Moved = fun() ->
        S2 = answer(7, recv(6, ?FAR, [ping], S1)),
        ?assertEqual(?FAR, S2#state.remote_addr),
        ?assertEqual(idle, (S2#state.mig)#mig.migration_state),
        events()
    end,
    ?assertMatch([{path_changed, _, ?FAR}], Moved()),
    [self() ! filler || _ <- lists:seq(1, 100)],
    ?assertEqual([], Moved()).

%% The owner caught up between two packets, before the timer.
told_before_the_next_data() ->
    S0 = start(),
    S1 = S0#state{cfg = (S0#state.cfg)#conn_cfg{max_owner_queue = 50}},
    [self() ! filler || _ <- lists:seq(1, 100)],
    S2 = recv(6, ?A, [ping], S1),
    drop_fillers(),
    _ = recv(7, ?A, [data(0, <<"hi">>, true)], S2),
    ?assertEqual(
        [
            {peer_address_changed, ?OLD, ?A},
            {stream_opened, 0},
            {stream_data, 0, <<"hi">>, true}
        ],
        events()
    ).

%% Back where the owner thinks it is: nothing to tell.
not_told_of_a_round_trip() ->
    S0 = start(),
    S1 = S0#state{cfg = (S0#state.cfg)#conn_cfg{max_owner_queue = 50}},
    [self() ! filler || _ <- lists:seq(1, 100)],
    S2 = recv(7, ?OLD, [ping], recv(6, ?A, [ping], S1)),
    drop_fillers(),
    ?assertEqual([], events()),
    ?assertEqual(undefined, (S2#state.mig)#mig.untold_addr).

%%====================================================================
%% Helpers
%%====================================================================

start() ->
    S0 = state(),
    S1 = recv(5, ?OLD, [ping], S0#state{
        cfg = (S0#state.cfg)#conn_cfg{notify_peer_address = true}
    }),
    [] = events(),
    S1.

data(StreamId, Data, Fin) -> data(StreamId, 0, Data, Fin).
data(StreamId, Offset, Data, Fin) -> {stream, StreamId, Offset, Data, Fin}.

recv(PN, From, Frames, State) ->
    quic_connection:server_recv_pass([packet(PN, Frames, State)], From, undefined, State).

packet(PN, Frames, #state{app_keys = {ClientKeys, _}, cfg = #conn_cfg{scid = SCID}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = ClientKeys,
    Payload = quic_connection:pad_for_header_protection(
        iolist_to_binary([quic_frame:encode(F) || F <- Frames])
    ),
    FirstByte = 16#40 bor (quic_packet:pn_length(PN) - 1),
    quic_aead:protect_short_packet(Cipher, Key, IV, HP, PN, FirstByte, SCID, Payload).

events() ->
    Self = self(),
    receive
        {quic, Self, Event} -> [Event | events()]
    after 0 -> []
    end.

drop_fillers() ->
    receive
        filler -> drop_fillers()
    after 0 -> ok
    end.

give_up(#state{mig = Mig} = S) ->
    Token = make_ref(),
    Pending = Mig#mig.pending_peer_validation,
    Expired = Pending#path_state{deadline = erlang:monotonic_time(millisecond) - 1},
    {keep_state, S1} = quic_connection:connected(
        info,
        {path_validation_timeout, Token},
        S#state{mig = Mig#mig{pending_peer_validation = Expired, path_validation_token = Token}}
    ),
    S1.

with_spare_cid(#state{cid_pool_state = Pool0} = S) ->
    {ok, Pool, _} = quic_cid:add_peer_cid(Pool0, 1, 0, <<"spare-ci">>, binary:copy(<<1>>, 16)),
    S#state{cid_pool_state = Pool}.

state() ->
    drop_fillers(),
    _ = events(),
    S0 = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    S0#state{
        max_data_local = ?WINDOW,
        cfg = (S0#state.cfg)#conn_cfg{
            max_owner_queue = infinity,
            fc_max_receive_window = ?WINDOW,
            max_stream_data_bidi_local = ?WINDOW,
            max_stream_data_bidi_remote = ?WINDOW,
            max_stream_data_uni = ?WINDOW
        },
        remote_addr = ?OLD,
        owner = self(),
        pmtu_state = quic_pmtu:new(),
        hs = (S0#state.hs)#hs{
            tls_state = handshake_complete, pn_initial = (S0#state.hs)#hs.pn_handshake
        }
    }.
