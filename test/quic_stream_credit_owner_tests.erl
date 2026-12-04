%%% -*- erlang -*-
%%%
%%% MAX_STREAMS for reclaimed peer streams waits while the owner is behind
%%% on its mailbox, as data credit does, and goes out once it catches up.

-module(quic_stream_credit_owner_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

%% Server: the client's first four unidirectional streams.
-define(UNI, [2, 6, 10, 14]).

withheld_while_owner_behind_test() ->
    Owner = owner(),
    S = resets(server(Owner)),
    ?assertEqual(4, S#state.max_streams_uni_local),
    ?assertEqual([], max_streams(S)),
    ?assertEqual(8, length(drain(Owner))).

released_once_owner_reads_test() ->
    Owner = owner(),
    S0 = resets(server(Owner)),
    drain(Owner),
    Ref = S0#state.credit_timer,
    receive
        {timeout, Ref, credit_retry} -> ok
    after 1000 -> error(no_credit_retry)
    end,
    {keep_state, S} = quic_connection:handle_common_event(
        info, {timeout, Ref, credit_retry}, connected, S0
    ),
    ?assertEqual(8, S#state.max_streams_uni_local),
    ?assertEqual({0, 0}, S#state.streams_reclaimed).

resets(S0) ->
    lists:foldl(
        fun(Id, S) -> quic_connection:process_frame(app, {reset_stream, Id, 0, 0}, S) end,
        S0,
        ?UNI
    ).

max_streams(#state{pend_frames = Frames}) ->
    [F || {max_streams, _, _} = F <- Frames].

server(Owner) ->
    S = quic_connection_test_support:with_keys_and_socket(
        quic_connection_test_support:state_for_role(server)
    ),
    S#state{
        coalesce = true,
        owner = Owner,
        streams = #{},
        max_streams_bidi_local = 4,
        max_streams_uni_local = 4,
        streams_credit_step = {2, 2},
        max_data_local = 1000,
        transport_params = #{},
        cfg = (S#state.cfg)#conn_cfg{fc_max_receive_window = 1000, max_owner_queue = 3}
    }.

%% Holds the connection's events until drained, so that only they count
%% towards its mailbox length.
owner() ->
    spawn_link(fun owner_loop/0).

owner_loop() ->
    receive
        {drain, From} ->
            From ! {drained, self(), events()},
            owner_loop()
    end.

events() ->
    receive
        {quic, _, Event} -> [Event | events()]
    after 0 -> []
    end.

drain(Owner) ->
    Owner ! {drain, self()},
    receive
        {drained, Owner, Events} -> Events
    end.
