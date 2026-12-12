%%% -*- erlang -*-
%%%
%%% A STOP_SENDING or RESET_STREAM repeated for a stream already in the
%%% state the first one put it in changes nothing, and the owner hears of
%%% it once (RFC 9000 Sections 3.1-3.5).

-module(quic_stop_sending_repeat_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

%% Server: the client's first bidirectional stream.
-define(BIDI, 0).

repeated_stop_sending_on_unseen_stream_test() ->
    flush(),
    S = frames(lists:duplicate(3, {stop_sending, ?BIDI, 7}), server()),
    ?assertEqual(
        [{stream_opened, ?BIDI}, {stop_sending, ?BIDI, 7}],
        owner_events()
    ),
    ?assertEqual(1, length([F || {reset_stream, _, _, _} = F <- S#state.pend_frames])).

repeated_stop_sending_after_fin_test() ->
    flush(),
    S0 = server(),
    Fin = (quic_connection:new_peer_stream(?BIDI, S0))#stream_state{
        send_fin = true, send_done = true
    },
    _ = frames(lists:duplicate(3, {stop_sending, ?BIDI, 7}), S0#state{streams = #{?BIDI => Fin}}),
    ?assertEqual([{stop_sending, ?BIDI, 7}], owner_events()).

repeated_reset_stream_on_unseen_stream_test() ->
    flush(),
    _ = frames(lists:duplicate(3, {reset_stream, ?BIDI, 7, 0}), server()),
    ?assertEqual(
        [{stream_opened, ?BIDI}, {stream_reset, ?BIDI, 7}],
        owner_events()
    ).

frames(Frames, S0) ->
    lists:foldl(fun(F, S) -> quic_connection:process_frame(app, F, S) end, S0, Frames).

server() ->
    S = quic_connection_test_support:with_keys_and_socket(
        quic_connection_test_support:state_for_role(server)
    ),
    S#state{
        coalesce = true,
        owner = self(),
        streams = #{},
        max_streams_bidi_local = 100,
        max_streams_uni_local = 100,
        max_data_local = 1000,
        transport_params = #{},
        cfg = (S#state.cfg)#conn_cfg{fc_max_receive_window = 1000}
    }.

owner_events() ->
    receive
        {quic, _, Event} -> [Event | owner_events()]
    after 0 -> []
    end.

flush() ->
    receive
        {quic, _, _} -> flush()
    after 0 -> ok
    end.
