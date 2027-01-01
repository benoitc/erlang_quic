%%% -*- erlang -*-
%%%
%%% What a server does with its paths and the client's connection IDs while
%%% the client moves (RFC 9000 Sections 5.1.2, 8.2.2 and 9).

-module(quic_client_moves_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(FIRST, {{127, 0, 0, 1}, 40000}).
-define(OTHER_PORT, {{127, 0, 0, 1}, 40009}).
-define(OTHER_IP, {{127, 0, 0, 9}, 40001}).
-define(THIRD_IP, {{127, 0, 0, 8}, 40002}).

%%====================================================================
%% Connection IDs
%%====================================================================

%% The client retires the ID of the path being validated, of the one to go
%% back to and of one it probed: each gets another (Section 5.1.2).
retired_ids_leave_every_path_test() ->
    S1 = move(?OTHER_IP, server(6, 3)),
    Probed = #path_state{
        remote_addr = ?THIRD_IP, status = validating, dcid = <<"spare-c2">>, dcid_seq = 2
    },
    Mig = S1#state.mig,
    S2 = new_id(5, 4, S1#state{mig = Mig#mig{alt_paths = [Probed]}}),
    S3 = new_id(7, 4, new_id(6, 4, S2)),
    Pending = quic_connection_test_support:pending_peer_path(S3),
    [Alt] = quic_connection_test_support:alt_paths(S3),
    ?assertEqual(S3#state.dcid, Pending#path_state.dcid),
    Back = (S3#state.mig)#mig.validated_dcid,
    ?assertEqual(3, length(lists:usort([S3#state.dcid, Back, Alt#path_state.dcid]))),
    [?assertNot(lists:member(C, retired(S3))) || C <- [S3#state.dcid, Back, Alt#path_state.dcid]].

%% The client probed with no spare ID, replaced its only one, then moves to
%% where it probed: no data goes there under the old one. A client that kept
%% the ID of ours it sends to is followed under the new one; another once it
%% gives a spare.
a_retired_id_does_not_come_back_with_a_probed_path_test() ->
    lists:foreach(
        fun({Move, Addr, Followed}) ->
            #state{mig = Mig} = S0 = server(2, 0),
            Probed = #path_state{remote_addr = Addr, status = validating, dcid = <<"peer-cid">>},
            S1 = new_id(1, 1, S0#state{mig = Mig#mig{alt_paths = [Probed]}}),
            ?assertEqual([<<"peer-cid">>], retired(S1)),
            S2 = Move(Addr, S1),
            ?assertEqual({Followed, <<"spare-c1">>}, {S2#state.remote_addr, S2#state.dcid}),
            S3 = Move(Addr, new_id(2, 1, S2)),
            ?assertEqual(Addr, S3#state.remote_addr),
            ?assertNot(lists:member(S3#state.dcid, retired(S3)))
        end,
        [
            {fun move/2, ?OTHER_PORT, ?OTHER_PORT},
            {fun move/2, ?OTHER_IP, ?OTHER_IP},
            {fun migrate/2, ?OTHER_PORT, ?FIRST},
            {fun migrate/2, ?OTHER_IP, ?FIRST}
        ]
    ).

%% A NAT changes the address and nothing else: the client is followed under the
%% ID it has, whether it gave spare ones or not (Section 9.5).
a_rebinding_is_followed_without_a_spare_id_test() ->
    lists:foreach(
        fun(Addr) ->
            S = move(Addr, server(2, 0)),
            ?assertEqual({Addr, <<"peer-cid">>}, {S#state.remote_addr, S#state.dcid}),
            Again = move(?THIRD_IP, S),
            ?assertEqual({?THIRD_IP, <<"peer-cid">>}, {Again#state.remote_addr, Again#state.dcid})
        end,
        [?OTHER_PORT, ?OTHER_IP]
    ).

%% A client that changes its address and its own ID, and gave no spare, is not
%% sent the ID it had at the first address (Section 9.5). It is followed with
%% the first packet that brings one.
a_client_that_changed_its_id_is_followed_once_it_gives_one_test() ->
    with_socket(fun(Addr, Sock) ->
        S1 = arrives(1, [ping], Addr, connected(server(2, 0))),
        ?assertEqual(1, (S1#state.pn_app)#pn_space.largest_recv),
        ?assertEqual({?FIRST, <<"peer-cid">>}, {S1#state.remote_addr, S1#state.dcid}),
        ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S1)),
        ?assertEqual([], received(Sock)),
        S2 = arrives(2, [{new_connection_id, 1, 0, <<"spare-c1">>, <<1:128>>}, ping], Addr, S1),
        ?assertEqual({Addr, <<"spare-c1">>}, {S2#state.remote_addr, S2#state.dcid}),
        Sent = received(Sock),
        ?assertNotEqual([], Sent),
        ?assertEqual([], [D || <<_, "peer-cid", _/binary>> = D <- Sent])
    end).

%% With no validated address yet either, and after a move the server gave up.
a_client_that_changed_its_id_again_waits_too_test() ->
    #state{mig = Mig} = S1 = migrate(?OTHER_IP, server(2, 1)),
    ?assertEqual(<<"spare-c1">>, S1#state.dcid),
    S2 = S1#state{mig = Mig#mig{peer_dcid = <<"own-cid1">>}},
    Unvalidated = S2#state{mig = (S2#state.mig)#mig{validated_addr = none}},
    Stays = migrate(?THIRD_IP, <<"own-cid2">>, Unvalidated),
    ?assertEqual({?OTHER_IP, <<"spare-c1">>}, {Stays#state.remote_addr, Stays#state.dcid}),
    %% Back at the first address, the ID there goes with the one of ours that
    %% was used there, not with the later one.
    Back = quic_connection:abandon_peer_validation(S2),
    ?assertEqual({?FIRST, <<"peer-cid">>}, {Back#state.remote_addr, Back#state.dcid}),
    There = fun(OwnCID) ->
        #state{remote_addr = Addr, dcid = DCID} = migrate(?THIRD_IP, OwnCID, Back),
        {Addr, DCID}
    end,
    ?assertEqual({?THIRD_IP, <<"peer-cid">>}, There(<<"own-cid0">>)),
    ?assertEqual({?THIRD_IP, <<"spare-c1">>}, There(<<"own-cid1">>)),
    ?assertEqual({?FIRST, <<"peer-cid">>}, There(<<"own-cid2">>)).

%% A NAT moves a client that has just migrated: it goes on under the ID it was
%% given for that, and the first address stays the one to go back to.
a_rebinding_after_a_migration_keeps_the_new_id_test() ->
    #state{mig = Mig} = S1 = migrate(?OTHER_IP, server(2, 1)),
    S2 = S1#state{mig = Mig#mig{peer_dcid = <<"own-cid1">>}},
    #path_state{challenge_data = There} = quic_connection_test_support:pending_peer_path(S2),
    S3 = migrate(?THIRD_IP, S2),
    ?assertEqual({?THIRD_IP, <<"spare-c1">>}, {S3#state.remote_addr, S3#state.dcid}),
    ?assertEqual([], retired(S3)),
    #path_state{challenge_data = Here} = quic_connection_test_support:pending_peer_path(S3),
    Back = quic_connection:abandon_peer_validation(S3),
    ?assertEqual({?FIRST, <<"peer-cid">>}, {Back#state.remote_addr, Back#state.dcid}),
    %% If the one it was moved from answers, that is the last validated one.
    Later = quic_connection:abandon_peer_validation(
        quic_connection:handle_path_response(There, S3)
    ),
    ?assertEqual({?OTHER_IP, <<"spare-c1">>}, {Later#state.remote_addr, Later#state.dcid}),
    Done = quic_connection:handle_path_response(Here, S3),
    ?assertEqual({?THIRD_IP, <<"spare-c1">>}, {Done#state.remote_addr, Done#state.dcid}),
    ?assertEqual([<<"peer-cid">>], retired(Done)).

%% The same on the way to the preferred address: its path has an ID of its own,
%% which goes on there and on no other socket.
a_rebinding_on_the_preferred_address_keeps_its_id_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    To = fun(Addr, OwnCID, #state{mig = Mig} = S) ->
        quic_connection:maybe_handle_address_change(
            {path, Via, Addr}, 1200, S#state{mig = Mig#mig{pass_dcid = OwnCID}}
        )
    end,
    Path = fun quic_connection_test_support:pending_peer_path/1,
    S1 = To(?FIRST, <<"own-cid1">>, server(2, 1)),
    ?assertMatch(#path_state{via = Via, dcid = <<"spare-c1">>}, Path(S1)),
    S2 = To(?OTHER_PORT, <<"own-cid1">>, S1),
    ?assertMatch(#path_state{remote_addr = ?OTHER_PORT, dcid = <<"spare-c1">>}, Path(S2)),
    ?assertEqual({<<"peer-cid">>, []}, {S2#state.dcid, retired(S2)}),
    %% One that changed its own ID as well needs another.
    ?assertMatch(#path_state{remote_addr = ?FIRST}, Path(To(?OTHER_PORT, <<"own-cid2">>, S1))),
    %% Nor does the ID used on the other socket serve here.
    None = To(?FIRST, <<"own-cid0">>, server(2, 0)),
    ?assertEqual({undefined, <<"peer-cid">>}, {Path(None), None#state.dcid}),
    gen_udp:close(Via).

%% An ID that went on from one address to the next is retired with the last of
%% them once the client is heard elsewhere, so that it can give another. With
%% none left its next move could not be followed.
an_id_kept_across_a_rebinding_is_retired_with_its_path_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    To = fun(Addr, #state{mig = Mig} = S) ->
        quic_connection:maybe_handle_address_change(
            {path, Via, Addr}, 1200, S#state{mig = Mig#mig{pass_dcid = <<"own-cid1">>}}
        )
    end,
    S1 = heard(quic_connection:abandon_peer_validation(To(?OTHER_PORT, To(?FIRST, server(2, 1))))),
    gen_udp:close(Via),
    ?assertEqual({<<"peer-cid">>, [<<"spare-c1">>]}, {S1#state.dcid, retired(S1)}),
    ?assertEqual(?OTHER_IP, (migrate(?OTHER_IP, new_id(2, 0, S1)))#state.remote_addr),
    %% The same without a preferred address, where the addresses it left keep
    %% it until they are forgotten.
    Second = migrate(?OTHER_IP, server(3, 1)),
    #state{mig = Mig2} = Second,
    Third = migrate(?THIRD_IP, Second#state{mig = Mig2#mig{peer_dcid = <<"own-cid1">>}}),
    Back = heard(quic_connection:abandon_peer_validation(Third)),
    ?assertEqual({?FIRST, [<<"spare-c1">>]}, {Back#state.remote_addr, retired(Back)}),
    %% One in use elsewhere stays.
    Kept = heard(quic_connection:abandon_peer_validation(move(?OTHER_PORT, server(2, 1)))),
    ?assertEqual({<<"peer-cid">>, []}, {Kept#state.dcid, retired(Kept)}).

%% The client's address did not answer in time, though the client is there. Its
%% ID stays with it until the client is heard at the address the server is back
%% at, so it can be followed there again.
an_address_given_up_keeps_its_id_until_the_client_is_heard_elsewhere_test() ->
    S1 = arrives(1, [ping], ?OTHER_IP, connected(server(2, 1))),
    S2 = quic_connection:abandon_peer_validation(S1),
    ?assertEqual({?FIRST, <<"peer-cid">>, []}, {S2#state.remote_addr, S2#state.dcid, retired(S2)}),
    There = arrives(2, [ping], ?OTHER_IP, S2),
    ?assertEqual({?OTHER_IP, <<"spare-c1">>}, {There#state.remote_addr, There#state.dcid}),
    %% Moved by a NAT since, it still has that ID.
    Since = arrives(2, [ping], ?THIRD_IP, S2),
    ?assertEqual({?THIRD_IP, <<"spare-c1">>}, {Since#state.remote_addr, Since#state.dcid}),
    %% A probe does not say where the client is, nor does a late packet.
    At = fun(PN, Frames) -> arrives(PN, Frames, <<"own-cid0">>, ?FIRST, S2) end,
    ?assertEqual([], retired(At(2, [{path_challenge, <<1:64>>}]))),
    ?assertEqual([], retired(At(0, [ping]))),
    Heard = At(2, [ping]),
    ?assertEqual([<<"spare-c1">>], retired(Heard)),
    ?assertEqual([], quic_connection_test_support:alt_paths(Heard)),
    %% One the client retires itself gets no other meanwhile.
    #state{cid_pool_state = Pool} = S2,
    Full = S2#state{cid_pool_state = Pool#cid_pool_state{local_active_limit = 4}},
    ?assert(quic_connection:has_unused_cid(new_id(3, 2, new_id(2, 2, Full)))).

%% The client probed from an address with the only ID it had to spare, and a NAT
%% moved it before it went on from there: the ID goes with the one of ours it
%% sends to (Section 9.5).
a_rebinding_after_a_probe_keeps_the_id_of_the_probe_test() ->
    S1 = arrives(1, [{path_challenge, <<1:64>>}], ?OTHER_IP, connected(server(2, 1))),
    ?assertEqual(?FIRST, S1#state.remote_addr),
    S2 = arrives(2, [ping], ?THIRD_IP, S1),
    ?assertEqual({?THIRD_IP, <<"spare-c1">>}, {S2#state.remote_addr, S2#state.dcid}),
    ?assertEqual(?FIRST, (arrives(2, [ping], <<"own-cid2">>, ?THIRD_IP, S1))#state.remote_addr).

%% The packets of one batch can be sent to two IDs of ours. The one of the last
%% counts, and one that does not authenticate says nothing.
each_packet_of_a_batch_tells_its_own_id_test() ->
    S0 = connected(server(2, 0)),
    Batch = [packet(1, [ping], <<"own-cid0">>, S0), packet(2, [ping], <<"own-cid1">>, S0)],
    S1 = quic_connection:server_recv_pass(Batch, ?FIRST, undefined, S0),
    ?assertEqual(<<"own-cid1">>, (S1#state.mig)#mig.peer_dcid),
    ?assertEqual(?OTHER_PORT, (arrives(3, [ping], ?OTHER_PORT, S1))#state.remote_addr),
    Forged = <<16#40, "own-cid0", 0:(8 * 60)>>,
    S2 = quic_connection:server_recv_pass(
        [Forged, packet(1, [ping], <<"own-cid1">>, S0)], ?OTHER_PORT, undefined, S0
    ),
    ?assertEqual({?FIRST, 1}, {S2#state.remote_addr, (S2#state.pn_app)#pn_space.largest_recv}).

%% A late 0-RTT packet can be sent to the ID the client made up for its first
%% ones. The client goes on with the one of ours, and a NAT can move it.
a_late_early_packet_does_not_change_the_id_test() ->
    #state{app_keys = {Early, _}, hs = Hs} = S = connected(server(2, 0)),
    S0 = S#state{hs = Hs#hs{early_keys = {Early, undefined}}},
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = Early,
    Payload = iolist_to_binary([quic_frame:encode(ping), <<0:800>>]),
    Length = quic_varint:encode(1 + byte_size(Payload) + 16),
    Read = fun(DCID) ->
        Header = <<16#D0, ?QUIC_VERSION_1:32, 8, DCID/binary, 8, "peer-cid", Length/binary>>,
        Packet = quic_aead:protect_long_packet(Cipher, Key, IV, HP, 1, Header, Payload),
        S1 = quic_connection:server_recv_pass([Packet], ?FIRST, undefined, S0),
        ?assertEqual(1, (S1#state.pn_app)#pn_space.largest_recv),
        S1
    end,
    lists:foreach(
        fun(DCID) ->
            S1 = Read(DCID),
            ?assertEqual(<<"own-cid0">>, (S1#state.mig)#mig.peer_dcid),
            S2 = arrives(2, [ping], <<"own-cid0">>, ?OTHER_PORT, S1),
            ?assertEqual(?OTHER_PORT, S2#state.remote_addr)
        end,
        [<<"made-up!">>, <<"own-cid0">>]
    ).

%% The client is on its way to the preferred address, from one that is not
%% validated yet, when a NAT moves it and it is heard on the listening socket
%% again: it is followed there under the ID it has.
a_client_heard_again_on_the_listening_socket_keeps_its_id_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    lists:foreach(
        fun(Validated) ->
            S1 = arrives(1, [ping], ?OTHER_IP, connected(server(3, 2))),
            ?assertEqual(<<"spare-c2">>, S1#state.dcid),
            Mig = S1#state.mig,
            S2 = S1#state{mig = Mig#mig{validated_addr = Validated}},
            S3 = quic_connection:server_recv_pass(
                [
                    packet(PN, F, <<"own-cid2">>, S2)
                 || {PN, F} <- [{2, [{path_challenge, <<2:64>>}]}, {3, [ping]}]
                ],
                ?OTHER_IP,
                Via,
                S2
            ),
            ?assertMatch(
                #path_state{via = Via, dcid = <<"spare-c1">>},
                quic_connection_test_support:pending_peer_path(S3)
            ),
            S4 = arrives(4, [ping], ?THIRD_IP, S3),
            ?assertEqual({?THIRD_IP, <<"spare-c2">>}, {S4#state.remote_addr, S4#state.dcid}),
            ?assertEqual([<<"spare-c1">>], retired(S4)),
            ?assertEqual(Validated, (S4#state.mig)#mig.validated_addr),
            %% With another ID of ours it needs one for that.
            S5 = arrives(4, [ping], <<"own-cid3">>, ?THIRD_IP, S3),
            ?assertNotEqual(?THIRD_IP, S5#state.remote_addr)
        end,
        [?FIRST, none]
    ),
    gen_udp:close(Via).

%% The ID that went on from one port to another at the preferred address is
%% retired when the client is back at the first one with an ID of its own.
the_id_of_a_replaced_path_does_not_stay_behind_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Pass = fun(PN, OwnCID, Addr, S) ->
        quic_connection:server_recv_pass([packet(PN, [ping], OwnCID, S)], Addr, Via, S)
    end,
    S0 = connected(server(3, 1)),
    Probe = packet(0, [{path_challenge, <<1:64>>}], <<"own-cid1">>, S0),
    S1 = Pass(
        1, <<"own-cid1">>, ?OTHER_IP, quic_connection:server_recv_pass([Probe], ?OTHER_IP, Via, S0)
    ),
    S2 = quic_connection:abandon_peer_validation(S1),
    S3 = Pass(2, <<"own-cid1">>, ?THIRD_IP, S2),
    S4 = Pass(3, <<"own-cid2">>, ?OTHER_IP, new_id(2, 0, S3)),
    gen_udp:close(Via),
    ?assertMatch(
        #path_state{remote_addr = ?OTHER_IP, dcid = <<"spare-c2">>},
        quic_connection_test_support:pending_peer_path(S4)
    ),
    ?assertEqual([<<"spare-c1">>], retired(S4)).

%% A packet that was sent to the ID the client uses on the path in use does not
%% move it to the preferred address, where it has to use another: someone copied
%% it. The server goes on where it is, also when the client has probed there,
%% and reads what the client sends next.
a_packet_copied_to_the_preferred_address_moves_nothing_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Read = fun(PN, Frames, OwnCID, Addr, To, S) ->
        quic_connection:server_recv_pass([packet(PN, Frames, OwnCID, S)], Addr, To, S)
    end,
    S1 = connected(server(4, 2)),
    S2 = Read(1, [{path_challenge, <<1:64>>}], <<"own-cid1">>, ?FIRST, Via, S1),
    [#path_state{challenge_data = Data}] = quic_connection_test_support:alt_paths(S2),
    Probed = Read(2, [{path_response, Data}], <<"own-cid1">>, ?FIRST, Via, S2),
    ?assertMatch([#path_state{status = validated}], quic_connection_test_support:alt_paths(Probed)),
    [
        begin
            Copied = Read(3, [ping], <<"own-cid0">>, From, Via, Before),
            ?assertEqual({?FIRST, S1#state.socket}, {Copied#state.remote_addr, Copied#state.socket}),
            ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(Copied)),
            Next = Read(4, [ping], <<"own-cid0">>, ?FIRST, undefined, Copied),
            ?assertEqual(4, (Next#state.pn_app)#pn_space.largest_recv)
        end
     || Before <- [S1, Probed], From <- [?FIRST, ?OTHER_IP]
    ],
    %% The client's own packet does move it.
    Moved = Read(3, [ping], <<"own-cid1">>, ?FIRST, Via, Probed),
    ?assertEqual(Via, Moved#state.socket),
    %% On its way there, a copy does not change the ID of that path.
    Going = Read(2, [ping], <<"own-cid1">>, ?FIRST, Via, S2),
    ?assertMatch(
        #path_state{peer_dcid = <<"own-cid1">>},
        quic_connection_test_support:pending_peer_path(
            Read(3, [ping], <<"own-cid0">>, ?FIRST, Via, Going)
        )
    ),
    gen_udp:close(Via).

%% The ID the client uses at the preferred address belongs there once it has
%% answered from there. A copy that comes to the listening socket, from any
%% address, neither moves the client nor makes that ID one of the original
%% address, so the client is followed when it goes on.
a_packet_copied_to_the_original_address_moves_nothing_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Read = fun(PN, Frames, Addr, To, S) ->
        quic_connection:server_recv_pass(
            [packet(PN, Frames, <<"own-cid1">>, S)], Addr, To, S
        )
    end,
    S1 = Read(1, [{path_challenge, <<1:64>>}], ?FIRST, Via, connected(server(4, 2))),
    [#path_state{challenge_data = Data}] = quic_connection_test_support:alt_paths(S1),
    S2 = Read(2, [{path_response, Data}], ?FIRST, Via, S1),
    lists:foreach(
        fun({Before, From}) ->
            Copied = Read(3, [ping], From, undefined, Before),
            ?assertEqual(?FIRST, Copied#state.remote_addr),
            ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(Copied)),
            Next = Read(4, [ping], ?FIRST, Via, Copied),
            case quic_connection_test_support:pending_peer_path(Next) of
                undefined ->
                    ?assertEqual(Via, Next#state.socket);
                #path_state{via = Via, challenge_data = Again} ->
                    Moved = Read(5, [{path_response, Again}], ?FIRST, Via, Next),
                    ?assertEqual(Via, Moved#state.socket)
            end
        end,
        [{S, From} || S <- [S1, S2], From <- [?FIRST, ?THIRD_IP]]
    ),
    gen_udp:close(Via).

%% The client starts to use another ID where it is, and the first packet under
%% it is copied to the preferred address. The challenge from there is answered
%% by a client that stays: where it is, or from there under yet another ID. The
%% server stays too, and goes on reading what the client sends.
a_client_that_stays_is_not_moved_by_its_answer_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Read = fun(PN, Frames, OwnCID, To, S) ->
        quic_connection:server_recv_pass([packet(PN, Frames, OwnCID, S)], ?FIRST, To, S)
    end,
    S0 = connected(server(4, 2)),
    %% The client has to have probed there (Section 9.6.2).
    Early = Read(1, [ping], <<"own-cid1">>, Via, S0),
    ?assertEqual(
        {undefined, []}, {
            quic_connection_test_support:pending_peer_path(Early),
            quic_connection_test_support:alt_paths(Early)
        }
    ),
    Probed = Read(0, [{path_challenge, <<1:64>>}], <<"own-cid2">>, Via, S0),
    Copied = Read(1, [ping], <<"own-cid1">>, Via, Probed),
    #path_state{challenge_data = Data, dcid = There} =
        quic_connection_test_support:pending_peer_path(Copied),
    lists:foreach(
        fun({OwnCID, To}) ->
            S1 = Read(2, [{path_response, Data}], OwnCID, To, Copied),
            ?assertEqual({S0#state.socket, <<"peer-cid">>}, {S1#state.socket, S1#state.dcid}),
            ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S1)),
            ?assertEqual(idle, (S1#state.mig)#mig.migration_state),
            ?assertMatch(
                [#path_state{status = validated, dcid = There}],
                quic_connection_test_support:alt_paths(S1)
            ),
            S2 = Read(3, [ping], <<"own-cid1">>, undefined, S1),
            Again = Read(4, [ping], <<"own-cid1">>, Via, S2),
            ?assertEqual(S0#state.socket, Again#state.socket),
            S3 = lists:foldl(
                fun(PN, S) -> Read(PN, [ping], <<"own-cid1">>, undefined, S) end,
                Again,
                [5, 6, 7, 8]
            ),
            ?assertEqual(8, (S3#state.pn_app)#pn_space.largest_recv),
            %% A NAT can still move it.
            S4 = arrives(9, [ping], ?OTHER_PORT, S3),
            ?assertEqual(?OTHER_PORT, S4#state.remote_addr)
        end,
        [{<<"own-cid1">>, undefined}, {<<"own-cid2">>, Via}]
    ),
    %% The client that did move answers from there under the same ID.
    Moved = Read(2, [{path_response, Data}], <<"own-cid1">>, Via, Copied),
    ?assertEqual({Via, There}, {Moved#state.socket, Moved#state.dcid}),
    ?assertMatch({Via, _}, quic_connection:home_of(<<"own-cid1">>, Moved)),
    gen_udp:close(Via).

%% Someone who copies the client's packets ahead of them, answers and all, can
%% make the server take an ID for one of another address. That lasts no longer
%% than the copying: a few packets of the client put it right, and it is
%% followed to the preferred address.
the_address_of_an_id_follows_the_client_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Read = fun(PN, Frames, Addr, To, S) ->
        quic_connection:server_recv_pass(
            [packet(PN, Frames, <<"own-cid1">>, S)], Addr, To, S
        )
    end,
    Home = fun(S) -> element(1, quic_connection:home_of(<<"own-cid1">>, S)) end,
    Probed = Read(1, [{path_challenge, <<1:64>>}], ?FIRST, Via, connected(server(6, 4))),
    ?assertEqual(Via, Home(Probed)),
    Copied = lists:foldl(
        fun(PN, S) -> Read(PN, [ping], ?THIRD_IP, undefined, S) end, Probed, [2, 3, 4]
    ),
    ?assertEqual({Via, ?FIRST}, {Home(Copied), Copied#state.remote_addr}),
    %% One of the client's own starts the count again.
    ?assertEqual(
        Via, Home(Read(6, [ping], ?THIRD_IP, undefined, Read(5, [ping], ?FIRST, Via, Copied)))
    ),
    Taken = Read(5, [ping], ?THIRD_IP, undefined, Copied),
    ?assertEqual({undefined, ?THIRD_IP}, {Home(Taken), Taken#state.remote_addr}),
    %% The copying stops.
    Back = lists:foldl(
        fun(PN, S) -> Read(PN, [ping], ?FIRST, Via, S) end, Taken, [6, 7, 8, 9]
    ),
    #path_state{via = Via, challenge_data = Data} =
        quic_connection_test_support:pending_peer_path(Back),
    Moved = Read(10, [{path_response, Data}], ?FIRST, Via, Back),
    ?assertEqual({Via, ?FIRST}, {Moved#state.socket, Moved#state.remote_addr}),
    gen_udp:close(Via).

%% The same when the client's probe was copied and the server never saw it come
%% to the preferred address (Section 9.6.2).
a_client_whose_probe_was_copied_is_followed_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Send = fun(PN, S) ->
        quic_connection:server_recv_pass(
            [packet(PN, [ping], <<"own-cid1">>, S)], ?FIRST, Via, S
        )
    end,
    S3 = lists:foldl(Send, connected(server(4, 2)), [1, 2, 3]),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S3)),
    ?assertMatch(
        #path_state{via = Via}, quic_connection_test_support:pending_peer_path(Send(4, S3))
    ),
    %% The ID of the handshake stays with the address the client connected to.
    Copies = lists:foldl(
        fun(PN, S) ->
            quic_connection:server_recv_pass(
                [packet(PN, [ping], <<"own-cid0">>, S)], ?FIRST, Via, S
            )
        end,
        connected(server(4, 2)),
        lists:seq(1, 20)
    ),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(Copies)),
    gen_udp:close(Via).

%% A copy of the client's first probe came to the original address ahead of it.
%% The client gets no answer and probes again, and is answered where it probes.
a_probe_repeated_after_a_copy_is_answered_test() ->
    with_socket(fun(Addr, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        Probe = fun(PN, From, To, S) ->
            quic_connection:server_recv_pass(
                [packet(PN, [{path_challenge, <<PN:64>>}], <<"own-cid1">>, S)], From, To, S
            )
        end,
        S0 = (connected(server(4, 3)))#state{remote_addr = Addr},
        S1 = Probe(1, ?THIRD_IP, undefined, S0),
        ?assertEqual([], received(Sock)),
        S2 = Probe(2, Addr, Via, S1),
        ?assertMatch([_], received(Sock)),
        %% Once the client sends data there, a probe copied elsewhere says
        %% nothing of it.
        S3 = quic_connection:server_recv_pass(
            [packet(3, [ping], <<"own-cid1">>, S2)], Addr, Via, S2
        ),
        ?assertEqual({Via, 0}, quic_connection:home_of(<<"own-cid1">>, S3)),
        S4 = Probe(4, ?THIRD_IP, undefined, S3),
        ?assertEqual({Via, 0}, quic_connection:home_of(<<"own-cid1">>, S4)),
        gen_udp:close(Via)
    end).

%% Every challenge is answered where it came from (Section 8.2.2), also one sent
%% to an ID that the client uses at the original address. It gets an ID of its
%% own for that (Section 9.5), or none is left to answer with. Nothing moves.
a_probe_under_the_id_of_another_address_is_answered_test() ->
    with_socket(fun(Addr, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        Read = fun(PN, Frames, S) ->
            quic_connection:server_recv_pass(
                [packet(PN, Frames, <<"own-cid0">>, S)], Addr, Via, S
            )
        end,
        S0 = (connected(server(4, 2)))#state{remote_addr = Addr},
        S1 = Read(1, [{path_challenge, <<1:64>>}], S0),
        [<<_, DCID:8/binary, _/binary>>] = received(Sock),
        ?assertNotEqual(<<"peer-cid">>, DCID),
        S2 = Read(2, [ping], S1),
        ?assertEqual({S0#state.socket, <<"peer-cid">>}, {S2#state.socket, S2#state.dcid}),
        ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S2)),
        _ = Read(
            1, [{path_challenge, <<1:64>>}], (connected(server(2, 0)))#state{remote_addr = Addr}
        ),
        ?assertEqual([], received(Sock)),
        gen_udp:close(Via)
    end).

%% The answer for the preferred address came in at the original one, while the
%% client's address there was not validated yet: that goes on, and so does its
%% limit (Section 8). The client is followed once it answers from there.
an_answer_from_elsewhere_keeps_the_limit_of_the_path_in_use_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Read = fun(PN, Frames, OwnCID, To, S) ->
        quic_connection:server_recv_pass([packet(PN, Frames, OwnCID, S)], ?OTHER_IP, To, S)
    end,
    S1 = Read(1, [ping], <<"own-cid1">>, undefined, connected(server(5, 4))),
    S2 = Read(2, [{path_challenge, <<2:64>>}], <<"own-cid2">>, Via, S1),
    S3 = Read(3, [ping], <<"own-cid2">>, Via, S2),
    #path_state{via = Via, challenge_data = Data} =
        quic_connection_test_support:pending_peer_path(S3),
    S4 = Read(4, [{path_response, Data}], <<"own-cid1">>, undefined, S3),
    ?assertMatch(
        #path_state{remote_addr = ?OTHER_IP, via = undefined, status = validating},
        quic_connection_test_support:pending_peer_path(S4)
    ),
    ?assertEqual({?OTHER_IP, ?FIRST}, {
        S4#state.remote_addr, (S4#state.mig)#mig.validated_addr
    }),
    ?assertNotEqual(infinity, quic_connection:amp_room(S4)),
    ?assert(is_integer(erlang:read_timer((S4#state.mig)#mig.path_validation_timer))),
    S5 = Read(5, [ping], <<"own-cid2">>, Via, S4),
    #path_state{via = Via, challenge_data = Again} =
        quic_connection_test_support:pending_peer_path(S5),
    ?assertNotEqual(Data, Again),
    S6 = Read(6, [{path_response, Again}], <<"own-cid2">>, Via, S5),
    gen_udp:close(Via),
    ?assertEqual(Via, S6#state.socket).

%% An answer moves the server only if the ID it came under still belongs there.
an_answer_under_an_id_used_elsewhere_moves_nothing_test() ->
    #state{mig = Mig} = S = server(2, 0),
    At = fun(Home) ->
        quic_connection:answered_under(<<"own-cid1">>, pref_sock, S#state{
            current_packet_via = pref_sock,
            mig = Mig#mig{pass_dcid = <<"own-cid1">>, homes = #{<<"own-cid1">> => {Home, 0}}}
        })
    end,
    ?assert(At(pref_sock)),
    ?assertNot(At(undefined)).

%% Only packets in a row count: one where the client is starts over.
copies_between_packets_of_the_client_do_not_add_up_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    #state{mig = Mig} = S = connected(server(4, 2)),
    Read = fun(PN, To, S0) ->
        quic_connection:server_recv_pass(
            [packet(PN, [ping], <<"own-cid1">>, S0)], ?FIRST, To, S0
        )
    end,
    Last = lists:foldl(
        fun(PN, S0) -> Read(2 * PN + 1, undefined, Read(2 * PN, Via, S0)) end,
        S#state{mig = Mig#mig{peer_dcid = <<"own-cid1">>}},
        lists:seq(1, 10)
    ),
    gen_udp:close(Via),
    ?assertEqual({undefined, 0}, quic_connection:home_of(<<"own-cid1">>, Last)).

%% An answer that comes in at another address validates the path in use all the
%% same (Section 8.2.3), and does not change which ID the client has there.
an_answer_from_elsewhere_keeps_the_id_of_the_path_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    S1 = move(?OTHER_PORT, connected(server(4, 2))),
    #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S1),
    S2 = quic_connection:server_recv_pass(
        [packet(1, [{path_response, Data}], <<"own-cid0">>, S1)], ?OTHER_PORT, Via, S1
    ),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(S2)),
    S3 = arrives(2, [ping], <<"own-cid0">>, {{127, 0, 0, 1}, 40010}, S2),
    ?assertEqual({{127, 0, 0, 1}, 40010}, S3#state.remote_addr),
    gen_udp:close(Via).

%% However many IDs the client goes through, few are kept: those it retired go.
few_homes_are_kept_test() ->
    Seen = fun(N, S) -> quic_connection:seen_at(undefined, <<N:64>>, 1, S) end,
    Most = lists:foldl(
        fun(N, S) ->
            Next = Seen(N, S),
            ?assert(map_size((Next#state.mig)#mig.homes) =< 17),
            Next
        end,
        server(2, 0),
        lists:seq(1, 2000)
    ),
    ?assertMatch({undefined, 0}, quic_connection:home_of(<<2000:64>>, Most)).

%% What is known of an ID goes with it.
a_retired_id_belongs_nowhere_test() ->
    #state{mig = Mig, cid_pool_state = Pool} = S0 = server(2, 0),
    {Pool1, Seq, _} = quic_cid:issue_cid(Pool, <<"own-cid1">>, undefined),
    S1 = quic_connection:handle_retire_connection_id(Seq, S0#state{
        cid_pool_state = Pool1, mig = Mig#mig{homes = #{<<"own-cid1">> => {undefined, 0}}}
    }),
    ?assertEqual(#{}, (S1#state.mig)#mig.homes).

%% A packet coalesced after one that was sent to another ID is ignored (Section
%% 12.2), so what is put in front of a packet does not change what its ID says.
a_coalesced_packet_for_another_id_is_ignored_test() ->
    S0 = connected(server(2, 0)),
    Header = fun(DCID) ->
        %% A Handshake packet, for keys that are gone.
        <<16#E0, ?QUIC_VERSION_1:32, 8, DCID/binary, 8, "peer-cid", 20, 0:(8 * 20)>>
    end,
    Read = fun(First, Then) ->
        #state{hs = Hs} = S0,
        S = S0#state{hs = Hs#hs{handshake_keys = undefined}},
        Datagram = <<(Header(First))/binary, (packet(1, [ping], Then, S))/binary>>,
        quic_connection:server_recv_pass([Datagram], ?OTHER_PORT, undefined, S)
    end,
    Ignored = Read(<<"own-cid0">>, <<"own-cid1">>),
    ?assertEqual(
        {undefined, ?FIRST}, {
            (Ignored#state.pn_app)#pn_space.largest_recv, Ignored#state.remote_addr
        }
    ),
    Same = Read(<<"own-cid0">>, <<"own-cid0">>),
    ?assertEqual(
        {1, ?OTHER_PORT}, {(Same#state.pn_app)#pn_space.largest_recv, Same#state.remote_addr}
    ).

%% In the handshake the client can give no spare ID. It goes from the ID it
%% made up to the one it was told to use (Section 7.2), and may be moved by a
%% NAT at the same time; any other change of ID is one of its own.
a_client_is_followed_in_the_handshake_under_the_id_it_was_told_to_use_test() ->
    Follow = fun(Used, Now) ->
        #state{mig = Mig} = S = unvalidated(server(2, 0)),
        Followed = follow(
            ?OTHER_IP, 1200, S#state{mig = Mig#mig{peer_dcid = Used, pass_dcid = Now}}
        ),
        Followed#state.remote_addr
    end,
    ?assertEqual(?OTHER_IP, Follow(<<"made-up!">>, <<"made-up!">>)),
    ?assertEqual(?OTHER_IP, Follow(<<"made-up!">>, <<"own-cid0">>)),
    ?assertEqual(?OTHER_IP, Follow(<<"own-cid0">>, <<"own-cid0">>)),
    ?assertEqual(?FIRST, Follow(<<"own-cid0">>, <<"own-cid1">>)),
    ?assertEqual(?FIRST, Follow(<<"own-cid0">>, <<"made-up!">>)).

%% The ID is read from the datagram, as is the one the client uses while it
%% stays where it is.
the_id_of_a_handshake_datagram_is_known_test() ->
    S = unvalidated(server(2, 0)),
    Long = <<16#c0, 1:32, 8, "made-up!", 0>>,
    ?assertMatch(
        #state{mig = #mig{pass_dcid = <<"made-up!">>}}, quic_connection:with_pass_dcid(Long, S)
    ),
    #state{hs = Hs, mig = Mig} = S,
    Newer = S#state{
        hs = Hs#hs{pn_initial = #pn_space{largest_recv = 4}},
        mig = Mig#mig{pass_dcid = <<"made-up!">>}
    },
    ?assertMatch(
        #state{mig = #mig{peer_dcid = <<"made-up!">>, pass_dcid = undefined}},
        quic_connection:note_hs_dcid(?FIRST, S, Newer)
    ),
    ?assertMatch(
        #state{mig = #mig{peer_dcid = <<"own-cid0">>, pass_dcid = undefined}},
        quic_connection:note_hs_dcid(?OTHER_IP, S, Newer)
    ).

%% The same for a client that moves again during the handshake, before any
%% of its addresses was validated.
a_retired_id_does_not_come_back_in_the_handshake_test() ->
    #state{mig = Mig} = S1 = move(?OTHER_IP, server(3, 1)),
    ?assertEqual(<<"spare-c1">>, S1#state.dcid),
    S2 = new_id(2, 1, S1#state{mig = Mig#mig{validated_addr = none}}),
    ?assertEqual([<<"peer-cid">>], retired(S2)),
    S3 = quic_connection:forget_peer_validation(S2),
    ?assertNot(lists:member(S3#state.dcid, retired(S3))).

%% The client retires every ID it gave, gives one more, and acknowledges the
%% retirement or not, in time or after the packet was declared lost. Whatever
%% path the server turns to next, it uses the one ID that is left, or for the
%% path to another of its sockets waits for the next.
no_path_brings_a_retired_id_back_test_() ->
    [
        {atom_to_list(Turn) ++ ", " ++ atom_to_list(Ack), fun() -> turn_after(Turn, Ack) end}
     || Turn <- [go_back, move_in_handshake, probed_path, late_answer],
        Ack <- [unacknowledged, acknowledged, acknowledged_late]
    ].

turn_after(Turn, Ack) ->
    {Turned, Retired, Uses} = turn(Turn, Ack),
    ?assertEqual({Turn, Uses}, {Turn, Turned#state.dcid}),
    ?assertNot(lists:member(Uses, retired(Turned))),
    ?assertEqual([], [C || C <- Retired, quic_cid:usable(Turned#state.cid_pool_state, C)]).

turn(go_back, Ack) ->
    S = all_retired(Ack, move(?OTHER_IP, server(2, 1))),
    Back = quic_connection:abandon_peer_validation(S),
    ?assertEqual(?FIRST, Back#state.remote_addr),
    {Back, given(), <<"spare-c2">>};
turn(move_in_handshake, Ack) ->
    #state{mig = Mig} = S0 = move(?OTHER_IP, server(2, 1)),
    S = all_retired(Ack, S0#state{mig = Mig#mig{validated_addr = none}}),
    {quic_connection:forget_peer_validation(S), given(), <<"spare-c2">>};
turn(probed_path, Ack) ->
    Addr = {{127, 0, 0, 1}, 40009},
    #state{mig = Mig} = S0 = server(2, 1),
    Probed = #path_state{
        remote_addr = Addr, status = validating, dcid = <<"spare-c1">>, dcid_seq = 1
    },
    S = all_retired(Ack, S0#state{mig = Mig#mig{alt_paths = [Probed]}}),
    Moved = move(Addr, S),
    ?assertEqual(Addr, Moved#state.remote_addr),
    {Moved, given(), <<"spare-c2">>};
turn(late_answer, Ack) ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    S0 = to_preferred(Via, ?FIRST, server(2, 1)),
    #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S0),
    %% The one that is left is in use on the other socket (Section 9.5): the
    %% path that answered is taken with the next.
    Waits = answered_at(Via, Data, all_retired(Ack, S0)),
    ?assertEqual({S0#state.socket, <<"spare-c2">>}, {Waits#state.socket, Waits#state.dcid}),
    {keep_state, Later} = quic_connection:handle_path_validation_timeout(Waits),
    ?assertEqual(
        (Waits#state.pn_app)#pn_space.next_pn, (Later#state.pn_app)#pn_space.next_pn
    ),
    Moved = new_id(3, 2, Later),
    ?assertEqual({Via, <<"spare-c3">>}, {Moved#state.socket, Moved#state.dcid}),
    ?assertEqual(undefined, quic_connection_test_support:pending_peer_path(Moved)),
    gen_udp:close(Via),
    {Moved, [<<"spare-c2">> | given()], <<"spare-c3">>}.

given() -> [<<"peer-cid">>, <<"spare-c1">>].

all_retired(Ack, State) ->
    S = new_id(2, 2, State),
    Frames = [{retire_connection_id, 0}, {retire_connection_id, 1}],
    case Ack of
        unacknowledged ->
            S;
        acknowledged ->
            Sent = [
                P
             || P <- maps:values(quic_loss:sent_packets(app, S#state.loss_state)),
                F <- P#sent_packet.frames,
                lists:member(F, Frames)
            ],
            ?assertMatch([_ | _], Sent),
            quic_connection:prune_retired_peer_cids(Sent, [], S);
        acknowledged_late ->
            quic_connection:prune_retired_peer_cids([], [Frames], S)
    end.

%% The frame that gave an ID comes again after the ID was used, retired and
%% that was acknowledged: the connection goes on, and the ID stays unused.
a_late_copy_of_an_id_is_ignored_test() ->
    lists:foreach(
        fun(Later) ->
            S0 = new_id(2, 2, server(2, 1)),
            S1 = quic_connection:prune_retired_peer_cids(
                [], [[{retire_connection_id, 0}, {retire_connection_id, 1}]], S0
            ),
            S2 = lists:foldl(fun(N, S) -> new_id(N, 0, S) end, S1, Later),
            S3 = new_id(1, 0, S2),
            ?assertEqual(undefined, S3#state.close_reason),
            ?assertEqual(S2#state.cid_pool_state, S3#state.cid_pool_state),
            ?assertEqual(
                Later =/= [], quic_connection:has_unused_cid(S3)
            )
        end,
        [[], [3]]
    ).

%% The last spare goes to the path in use, and its retirement is
%% acknowledged: the other path stays silent, then answers under the next ID
%% the client gives.
a_path_without_an_id_waits_for_one_test() ->
    with_socket(fun(Addr, Sock) ->
        #state{mig = Mig} = S0 = server(3, 1),
        Probed = #path_state{
            remote_addr = Addr,
            status = validating,
            dcid = <<"spare-c1">>,
            dcid_seq = 1,
            bytes_received = 1200
        },
        S1 = all_retired(acknowledged_late, S0#state{mig = Mig#mig{alt_paths = [Probed]}}),
        [Waiting] = quic_connection_test_support:alt_paths(S1),
        _ = quic_connection:send_path_challenge(Addr, <<1:64>>, Waiting#path_state.dcid, S1),
        ?assertEqual([], received(Sock)),
        S2 = new_id(3, 2, S1),
        [Served] = quic_connection_test_support:alt_paths(S2),
        ?assertEqual(<<"spare-c3">>, Served#path_state.dcid),
        _ = quic_connection:send_path_challenge(Addr, <<1:64>>, Served#path_state.dcid, S2),
        ?assertMatch([<<_, "spare-c3", _/binary>>], received(Sock))
    end).

%% The server retired the ID it gave with its preferred address while the
%% client was probing there. The client moves under the one that took its
%% place. When the only one left is in use at the first address, it moves once
%% the server gives another (Section 9.5).
the_client_does_not_move_under_a_retired_id_test_() ->
    Acked = [{retire_connection_id, 0}, {retire_connection_id, 1}],
    [
        ?_test(client_moves(Given, Late, Under))
     || {Given, Under} <- [{[2], waits}, {[2, 3], <<"server-3">>}],
        Late <- [[], [Acked]]
    ].

client_moves(Given, Late, Under) ->
    Preferred = {{127, 0, 0, 1}, 9},
    C0 = quic_connection_test_support:client_with_preferred_address(true),
    C1 = quic_connection:maybe_probe_preferred_address(C0#state{
        remote_addr = ?FIRST,
        owner = spawn(fun() -> ok end),
        pmtu_state = quic_pmtu:new()
    }),
    C2 = lists:foldl(
        fun(N, C) ->
            CID = <<"server-", (integer_to_binary(N))/binary>>,
            quic_connection:process_frame(app, {new_connection_id, N, 2, CID, <<N:128>>}, C)
        end,
        C1,
        Given
    ),
    ?assertEqual({?FIRST, <<"server-2">>}, {C2#state.remote_addr, C2#state.dcid}),
    C3 = quic_connection:prune_retired_peer_cids([], Late, C2),
    [#path_state{challenge_data = Data}] = quic_connection_test_support:alt_paths(C3),
    C4 = quic_connection:handle_path_response(Data, C3),
    case Under of
        waits ->
            ?assertEqual({?FIRST, <<"server-2">>}, {C4#state.remote_addr, C4#state.dcid}),
            C5 = quic_connection:process_frame(
                app, {new_connection_id, 3, 2, <<"server-3">>, <<3:128>>}, C4
            ),
            ?assertEqual({Preferred, <<"server-3">>}, {C5#state.remote_addr, C5#state.dcid}),
            ?assertEqual([], quic_connection_test_support:alt_paths(C5)),
            ?assertNot(lists:member(<<"server-3">>, retired(C5)));
        _ ->
            ?assertEqual({Preferred, Under}, {C4#state.remote_addr, C4#state.dcid}),
            ?assertNot(lists:member(Under, retired(C4)))
    end.

%% The client retired the ID of an address it had probed and gave no spare,
%% then probes from there again. As from a new address, it is answered under
%% the ID in use if it still sends to the same one of ours (Section 9.5).
a_probed_address_without_its_id_is_answered_test() ->
    with_socket(fun(Addr, Sock) ->
        #state{mig = Mig} = S0 = server(2, 1),
        Probed = #path_state{
            remote_addr = Addr,
            status = validating,
            dcid = <<"spare-c1">>,
            dcid_seq = 1,
            bytes_received = 1200
        },
        S1 = all_retired(acknowledged, S0#state{mig = Mig#mig{alt_paths = [Probed]}}),
        Probe = fun(PassDCID) ->
            Mig1 = S1#state.mig,
            quic_connection:answer_probe_on_new_path(Addr, [<<9:64>>], S1#state{
                mig = Mig1#mig{peer_dcid = <<"own-cid0">>, pass_dcid = PassDCID},
                current_packet_source = Addr
            })
        end,
        S2 = Probe(<<"own-cid0">>),
        ?assertMatch([<<_, "spare-c2", _/binary>>], received(Sock)),
        ?assertMatch(
            [#path_state{dcid = <<"spare-c2">>, bytes_received = 1200}],
            quic_connection_test_support:alt_paths(S2)
        ),
        _ = Probe(<<"own-cid1">>),
        ?assertEqual([], received(Sock))
    end).

%% A client that migrated twice still has an entry for the server's address
%% from the first time, with an ID it gave up. It answers a challenge there
%% under the ID in use.
the_path_in_use_is_answered_under_the_id_in_use_test() ->
    with_socket(fun(Addr, Sock) ->
        C0 = quic_connection_test_support:client_with_preferred_address(true),
        C1 = C0#state{remote_addr = Addr, cc_state = quic_cc:new(#{})},
        #state{mig = Mig, dcid = Used} = C1,
        Earlier = #path_state{remote_addr = Addr, status = validating, dcid = <<"given-up">>},
        _ = quic_connection:send_path_response_to_addr(
            Addr, [<<9:64>>], C1#state{mig = Mig#mig{alt_paths = [Earlier]}}
        ),
        Size = byte_size(Used),
        ?assertMatch([<<_, Used:Size/binary, _/binary>>], received(Sock))
    end).

%% With nothing to replace it, the path is silent until the client gives
%% another.
no_packet_under_a_retired_id_test() ->
    with_socket(fun(Addr, Sock) ->
        S0 = server(2, 1),
        S1 = quic_connection:send_path_challenge(Addr, <<1:64>>, <<"spare-c1">>, S0),
        ?assertMatch([_], received(Sock)),
        S2 = new_id(2, 2, S1),
        _ = quic_connection:send_path_challenge(Addr, <<2:64>>, <<"spare-c1">>, S2),
        _ = quic_connection:send_path_frames(
            Addr, undefined, <<"spare-c1">>, [{path_response, <<3:64>>}], S2
        ),
        ?assertEqual([], received(Sock))
    end).

%% The client retired all its IDs but the one of an address that did not
%% validate, and sent to the same ID of ours from both, as when the network
%% moved it or someone made it look so. The server goes back with that one
%% (Section 9.5), and does not retire it.
the_only_id_left_is_not_retired_on_the_way_back_test() ->
    S1 = new_id(2, 2, move(?OTHER_IP, server(2, 1))),
    ?assertEqual(<<"spare-c2">>, S1#state.dcid),
    S2 = quic_connection:abandon_peer_validation(S1),
    ?assertEqual(?FIRST, S2#state.remote_addr),
    ?assertEqual(<<"spare-c2">>, S2#state.dcid),
    ?assertEqual([<<"peer-cid">>, <<"spare-c1">>], lists:sort(retired(S2))).

%% The same for a client that had changed its own ID to move: the ID that is
%% left belongs to the address it went to. The server is back at the first one
%% and sends nothing there until the client gives it an ID.
nothing_is_sent_after_going_back_without_an_id_test() ->
    with_socket(fun(First, Sock) ->
        S1 = gone_back_without_an_id(First),
        ?assertEqual({First, 0}, {S1#state.remote_addr, quic_connection:amp_room(S1)}),
        ?assertNot(quic_cid:usable(S1#state.cid_pool_state, S1#state.dcid)),
        _ = received(Sock),
        S2 = quic_connection:send_frame({stream, 1, 0, <<"data">>, false}, S1),
        S3 = quic_connection:handle_pto_timeout(S2#state{pto_space = app}),
        ?assertEqual([], received(Sock)),
        S4 = new_id(3, 2, S3),
        ?assertEqual({First, <<"spare-c3">>}, {S4#state.remote_addr, S4#state.dcid}),
        ?assertEqual({infinity, []}, {quic_connection:amp_room(S4), (S4#state.mig)#mig.held}),
        Sent = received(Sock),
        ?assertNotEqual([], Sent),
        ?assertEqual([], [D || D <- Sent, binary:match(D, <<"spare-c3">>) =:= nomatch]),
        %% What was lost meanwhile can be sent again.
        ?assertNotEqual(#{}, quic_loss:sent_packets(app, S4#state.loss_state))
    end).

%% The client is where that ID belongs after all: it is followed there again.
%% Or it still sends to the ID of ours it used there, now from the first
%% address: the ID it has goes with that one (Section 9.5).
the_id_left_serves_the_client_that_has_it_test() ->
    S1 = gone_back_without_an_id(?FIRST),
    There = migrate(?OTHER_IP, S1),
    ?assertEqual({?OTHER_IP, <<"spare-c2">>}, {There#state.remote_addr, There#state.dcid}),
    ?assertEqual({?FIRST, <<"spare-c2">>}, {
        (migrate(?FIRST, S1))#state.remote_addr, (migrate(?FIRST, S1))#state.dcid
    }),
    ?assertEqual(0, quic_connection:amp_room(migrate(?FIRST, <<"own-cid2">>, S1))),
    %% Any other address needs one of its own.
    ?assertEqual(?FIRST, (migrate(?THIRD_IP, <<"own-cid2">>, S1))#state.remote_addr).

%% A client went from First to ?OTHER_IP on purpose, retired both IDs it had
%% given and left one, and does not answer there.
gone_back_without_an_id(First) ->
    S0 = migrate(?OTHER_IP, (server(2, 1))#state{remote_addr = First}),
    S1 = new_id(2, 2, S0#state{mig = (S0#state.mig)#mig{peer_dcid = <<"own-cid1">>}}),
    ?assertEqual(<<"spare-c2">>, S1#state.dcid),
    quic_connection:abandon_peer_validation(S1).

%% Nor does a client that comes back to an earlier address on purpose, under
%% another ID of ours, get the ID it has at the later one.
a_client_that_comes_back_with_another_id_waits_for_one_test() ->
    with_socket(fun(First, Sock) ->
        S1 = move(?OTHER_IP, connected((server(2, 0))#state{remote_addr = First})),
        S2 = arrives(
            1,
            [{new_connection_id, 1, 1, <<"spare-c1">>, <<1:128>>}, ping],
            <<"own-cid0">>,
            ?OTHER_IP,
            S1
        ),
        ?assertEqual({?OTHER_IP, <<"spare-c1">>}, {S2#state.remote_addr, S2#state.dcid}),
        _ = received(Sock),
        S3 = arrives(2, [ping], First, S2),
        _ = quic_connection:send_frame({stream, 1, 0, <<"data">>, false}, S3),
        ?assertEqual({First, []}, {S3#state.remote_addr, received(Sock)}),
        %% One that kept it is served.
        S4 = arrives(2, [ping], <<"own-cid0">>, First, S2),
        ?assertEqual({First, <<"spare-c1">>}, {S4#state.remote_addr, S4#state.dcid})
    end).

%% The client retired all its IDs but one while it was on its way to the
%% preferred address, and that one is in use on the listening socket. It does
%% not go out on the other (Section 9.5).
the_id_left_stays_on_its_socket_test() ->
    with_socket(fun(Addr, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        Pass = fun(PN, Frames, S) ->
            quic_connection:server_recv_pass(
                [packet(PN, Frames, <<"own-cid2">>, S)], Addr, Via, S
            )
        end,
        S1 = arrives(1, [ping], Addr, connected(server(4, 2))),
        S2 = Pass(2, [ping], S1),
        S3 = Pass(3, [{new_connection_id, 3, 3, <<"spare-c3">>, <<3:128>>}, ping], S2),
        ?assertEqual({Addr, <<"spare-c3">>}, {S3#state.remote_addr, S3#state.dcid}),
        S4 = quic_connection:abandon_peer_validation(S3),
        _ = received(Sock),
        S5 = Pass(4, [{path_challenge, <<7:64>>}], S4),
        ?assertEqual([], received(Sock)),
        %% It still serves the address it was used at.
        S6 = arrives(5, [ping], Addr, S5),
        ?assertEqual({Addr, <<"spare-c3">>}, {S6#state.remote_addr, S6#state.dcid}),
        gen_udp:close(Via)
    end).

%% The ID of the path the server may go back to is not given to another.
the_id_of_the_last_validated_path_is_kept_test() ->
    S1 = move(?OTHER_IP, server(4, 1)),
    ?assertEqual(<<"spare-c1">>, S1#state.dcid),
    ?assertEqual(<<"peer-cid">>, (S1#state.mig)#mig.validated_dcid),
    ?assertEqual(none, quic_cid:bind_peer_cid(S1#state.cid_pool_state, third, S1#state.dcid)).

%% Giving up a probed path can retire one ID too many, and that ends the
%% connection.
a_close_from_the_probe_timer_ends_the_connection_test() ->
    Data = <<9:64>>,
    Path = #path_state{
        remote_addr = ?OTHER_IP,
        status = validating,
        challenge_data = Data,
        challenge_count = 3,
        dcid = <<"spare-c1">>,
        dcid_seq = 1
    },
    #state{mig = Mig, cid_pool_state = Pool} = S0 = server(1, 1),
    Retired = [
        #cid_entry{seq_num = N, cid = <<N:64>>, status = retired}
     || N <- lists:seq(100, 107)
    ],
    S1 = S0#state{
        mig = Mig#mig{alt_paths = [Path]},
        cid_pool_state = Pool#cid_pool_state{peer = Retired ++ Pool#cid_pool_state.peer}
    },
    ?assertMatch(
        {next_state, draining, #state{
            close_reason = {transport, ?QUIC_CONNECTION_ID_LIMIT_ERROR, _}
        }},
        quic_connection:connected(info, {path_probe_timeout, ?OTHER_IP, Data}, S1)
    ).

%%====================================================================
%% Challenges and answers
%%====================================================================

%% Section 8.2.2: at least 1200 bytes, where the challenge came from, also
%% before the handshake is over.
answers_in_the_handshake_are_padded_test() ->
    with_socket(fun(Addr, Sock) ->
        Answer = fun(Rx) ->
            #state{hs = Hs} = S = server(1, 0),
            quic_connection:answer_path_challenges([<<1:64>>], S#state{
                remote_addr = Addr,
                current_packet_source = Addr,
                hs = Hs#hs{address_validated = false, amp_rx = Rx, amp_tx = 0}
            })
        end,
        #state{hs = Hs1} = Answer(1200),
        ?assertMatch([D] when byte_size(D) >= 1200, received(Sock)),
        ?assert(Hs1#hs.amp_tx >= 1200),
        %% As far as the limit of Section 8 allows.
        _ = Answer(100),
        ?assertMatch([D] when byte_size(D) =< 300, received(Sock))
    end).

%% Section 9.3.3: the path in use is challenged when the client moves to
%% the preferred address, also when it probed that one first.
the_path_in_use_is_challenged_test() ->
    with_socket(fun(Addr, Sock) ->
        {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
        #state{mig = Mig} = S0 = (server(4, 2))#state{remote_addr = Addr},
        S1 = to_preferred(Via, Addr, S0),
        ?assertEqual(Addr, (quic_connection_test_support:old_path(S1))#path_state.remote_addr),
        ?assertEqual(2, length(received(Sock))),
        Probed = #path_state{
            remote_addr = Addr,
            via = Via,
            status = validated,
            dcid = <<"spare-c1">>,
            dcid_seq = 1,
            peer_dcid = <<"own-cid1">>
        },
        S2 = to_preferred(Via, Addr, S0#state{
            mig = Mig#mig{alt_paths = [Probed]}
        }),
        ?assertEqual(Via, S2#state.socket),
        ?assertMatch([_ | _], [D || D <- received(Sock), byte_size(D) >= 1200]),
        gen_udp:close(Via)
    end).

%% The packet that moves the client during the handshake can probe the new
%% address too. One entry stays for it, with what was sent there, so nothing
%% is left to limit the address once it is validated (Section 8.1).
an_address_probed_as_the_client_moves_there_has_one_path_test() ->
    with_socket(fun(Addr, Sock) ->
        #state{mig = Mig} = S0 = server(4, 2),
        Probed = #path_state{
            remote_addr = Addr,
            status = validating,
            dcid = <<"spare-c1">>,
            dcid_seq = 1,
            bytes_received = 1300,
            bytes_sent = 1200
        },
        S1 = quic_connection:challenge_handshake_peer(
            Addr, 1300, true, S0#state{mig = Mig#mig{alt_paths = [Probed]}}
        ),
        ?assertEqual([], quic_connection_test_support:alt_paths(S1)),
        #path_state{bytes_received = Rx, bytes_sent = Tx, challenge_data = Data} =
            quic_connection_test_support:pending_peer_path(S1),
        ?assertEqual(1300, Rx),
        ?assert(Tx >= 2400),
        ?assertMatch([_ | _], received(Sock)),
        S2 = quic_connection:handle_path_response(Data, S1),
        ?assertEqual(infinity, quic_connection:amp_room(S2))
    end).

%%====================================================================
%% The limit on an address that is not validated (Section 8)
%%====================================================================

%% What answered a probe still counts when the client moves there.
a_probed_address_keeps_its_limit_test() ->
    with_socket(fun(Addr, Sock) ->
        #state{mig = Mig} = S0 = server(4, 2),
        Probed = #path_state{
            remote_addr = Addr,
            status = validating,
            dcid = <<"spare-c1">>,
            dcid_seq = 1,
            bytes_received = 100,
            bytes_sent = 290,
            short_challenges = [<<7:64>>]
        },
        S1 = quic_connection:maybe_handle_address_change(
            Addr, 100, S0#state{mig = Mig#mig{alt_paths = [Probed]}}
        ),
        ?assertEqual(Addr, S1#state.remote_addr),
        ?assertEqual(10, quic_connection:amp_room(S1)),
        ?assertEqual([], received(Sock)),
        %% And the challenge it was sent can still be answered.
        S2 = quic_connection:handle_path_response(<<7:64>>, S1),
        ?assertEqual(infinity, quic_connection:amp_room(S2))
    end).

%% An address the client proved it owns is not limited again.
a_validated_probed_address_has_no_limit_test() ->
    #state{mig = Mig} = S0 = server(4, 2),
    Probed = #path_state{
        remote_addr = ?OTHER_IP,
        status = validated,
        dcid = <<"spare-c1">>,
        dcid_seq = 1,
        bytes_received = 1200,
        bytes_sent = 90000
    },
    S1 = quic_connection:maybe_handle_address_change(
        ?OTHER_IP, 1200, S0#state{mig = Mig#mig{alt_paths = [Probed]}}
    ),
    ?assertEqual(infinity, quic_connection:amp_room(S1)).

%% During the handshake a datagram raises the limit of the address it came
%% from, not of the one in use.
another_address_does_not_raise_the_limit_test() ->
    S0 = unvalidated(server(2, 0)),
    Junk = <<0:(8 * 1200)>>,
    #state{hs = Hs1} = S1 = quic_connection:handle_packet(?FIRST, Junk, S0),
    ?assertEqual(1200, Hs1#hs.amp_rx),
    #state{hs = Hs2} = S2 = quic_connection:handle_packet(?OTHER_IP, Junk, S1),
    ?assertEqual(1200, Hs2#hs.amp_rx),
    #state{hs = Hs3} = quic_connection:handle_packets_batch(?OTHER_IP, [Junk, Junk], S2),
    ?assertEqual(1200, Hs3#hs.amp_rx).

%% Followed before there are keys to validate it, the new address starts
%% with what it sent itself.
a_client_followed_without_keys_starts_a_new_limit_test() ->
    S0 = unvalidated((server(2, 0))#state{app_keys = undefined}),
    Before = S0#state{hs = (S0#state.hs)#hs{amp_rx = 1200, amp_tx = 3000}},
    S1 = follow(?OTHER_IP, 1250, Before),
    ?assertEqual(?OTHER_IP, S1#state.remote_addr),
    ?assertEqual({1250, 0}, {(S1#state.hs)#hs.amp_rx, (S1#state.hs)#hs.amp_tx}).

%% The datagram being filled when the client is followed goes to the new
%% address and counts there, or to the old one when that is too much.
the_open_datagram_counts_for_the_new_address_test() ->
    with_socket(fun(Addr, Sock) ->
        S0 = unvalidated((server(2, 0))#state{remote_addr = Addr}),
        Open = {[], [binary:copy(<<1>>, 900)], 900, false},
        Before = S0#state{hs = (S0#state.hs)#hs{amp_rx = 5000, amp_tx = 900, dgram = Open}},
        S1 = follow(?OTHER_IP, 301, Before),
        ?assertEqual([], received(Sock)),
        ?assertEqual(3, quic_connection:amp_room(S1)),
        S2 = follow(?OTHER_IP, 299, Before),
        ?assertMatch([D] when byte_size(D) =:= 900, received(Sock)),
        ?assert(quic_connection:amp_room(S2) =< 3 * 299),
        #state{hs = Hs} = follow(?OTHER_IP, 301, Before#state{app_keys = undefined}),
        ?assertEqual({301, 900}, {Hs#hs.amp_rx, Hs#hs.amp_tx})
    end).

%% An address that shared the ID of the path the server gives up is given up as
%% well. It keeps its count, and gets nothing until the client sends from there
%% again.
a_probed_address_keeps_its_count_when_it_is_given_up_test() ->
    with_socket(fun(Addr, Sock) ->
        #state{mig = Mig} = S1 = move(?OTHER_IP, server(3, 1)),
        Probed = #path_state{
            remote_addr = Addr,
            status = validating,
            dcid = S1#state.dcid,
            bytes_received = 100,
            bytes_sent = 290
        },
        S2 = quic_connection:abandon_peer_validation(
            S1#state{mig = Mig#mig{alt_paths = [Probed]}}
        ),
        ?assertMatch(
            [#path_state{status = failed, bytes_received = 100, bytes_sent = 290}],
            [
                P
             || #path_state{remote_addr = A} = P <- quic_connection_test_support:alt_paths(S2),
                A =:= Addr
            ]
        ),
        ?assertEqual([], received(Sock)),
        S3 = move(Addr, 100, new_id(2, 0, S2)),
        ?assertEqual(10, quic_connection:amp_room(S3)),
        ?assertNot(lists:member(S3#state.dcid, retired(S3)))
    end).

%% The probed path that makes room for another shared its ID with the path in
%% use: that ID stays.
a_dropped_probe_does_not_retire_the_id_in_use_test() ->
    #state{mig = Mig, dcid = Current} = S0 = server(6, 3),
    Probe = fun(N) -> #path_state{remote_addr = {{127, 0, 0, 1}, 41000 + N}} end,
    Shared = (Probe(9))#path_state{dcid = Current, dcid_seq = 0},
    Others = [Probe(N) || N <- lists:seq(1, 4)] ++ [Shared],
    S1 = quic_connection:keep_probed_path(Probe(0), Others, S0#state{mig = Mig}),
    ?assertNot(
        lists:keymember(
            Shared#path_state.remote_addr,
            #path_state.remote_addr,
            quic_connection_test_support:alt_paths(S1)
        )
    ),
    ?assertEqual([], retired(S1)).

%% During the handshake, a packet from another address does not send what is
%% held to the old one before it is known whether the client moved.
a_held_flight_waits_for_the_address_test() ->
    S0 = unvalidated(server(2, 0)),
    Held = queue:from_list([{<<0:80>>, [ping]}]),
    Hs = S0#state.hs,
    S1 = S0#state{
        hs = Hs#hs{
            address_validated = true,
            pending_hs = #{initial => Held},
            pending_hs_bytes = #{initial => 10}
        },
        current_packet_source = ?OTHER_IP
    },
    ?assertEqual(S1, quic_connection:drain_pending_hs(S1)),
    S2 = quic_connection:drain_pending_hs(quic_connection:peer_decided(S1)),
    ?assertNotEqual(Held, maps:get(initial, (S2#state.hs)#hs.pending_hs, none)).

%% Nor is what was lost sent again to the old address meanwhile.
a_lost_packet_waits_for_the_address_test() ->
    with_socket(fun(Addr, Sock) ->
        S0 = unvalidated((server(2, 0))#state{remote_addr = Addr}),
        Hs = S0#state.hs,
        S1 = S0#state{
            hs = Hs#hs{address_validated = true}, current_packet_source = ?OTHER_IP
        },
        Lost = #sent_packet{
            pn = 0,
            time_sent = 0,
            ack_eliciting = true,
            in_flight = true,
            size = 100,
            frames = [{crypto, 0, <<0:800>>}]
        },
        S2 = quic_connection:retransmit_lost_handshake(handshake, [Lost], S1),
        ?assertEqual([], received(Sock)),
        ?assertEqual(1, queue:len(maps:get(handshake, (S2#state.hs)#hs.pending_hs)))
    end).

%% During the handshake the new address is challenged at once when that leaves
%% room for the flight that may have to go again, and once more when the
%% client can surely read it. An answer to either validates the path.
a_move_in_the_handshake_is_challenged_when_there_is_room_test() ->
    with_socket(fun(Addr, Sock) ->
        S0 = unvalidated(server(2, 0)),
        Sent = fun(Bytes) ->
            S0#state{cc_state = quic_cc:on_packet_sent(S0#state.cc_state, Bytes)}
        end,
        %% 3600 bytes may go there: a challenge takes 1200 of them.
        Moved = follow(Addr, 1200, Sent(2400)),
        ?assertMatch([D] when byte_size(D) >= 1200, received(Sock)),
        _ = follow(Addr, 1200, Sent(2401)),
        ?assertEqual([], received(Sock)),
        _ = follow(Addr, 46, Sent(0)),
        ?assertEqual([], received(Sock)),
        Hs = Moved#state.hs,
        Done = quic_connection:challenge_after_handshake(
            Moved#state{hs = Hs#hs{address_validated = true, tls_state = handshake_complete}}
        ),
        ?assertMatch([D] when byte_size(D) >= 1200, received(Sock)),
        Data = fun(S) ->
            (quic_connection_test_support:pending_peer_path(S))#path_state.challenge_data
        end,
        ?assertNotEqual(Data(Moved), Data(Done)),
        [
            ?assertEqual(
                undefined,
                quic_connection_test_support:pending_peer_path(
                    quic_connection:handle_path_response(Answer, Done)
                )
            )
         || Answer <- [Data(Moved), Data(Done)]
        ]
    end).

%% The client moved twice before its handshake was complete. Both addresses
%% it left are challenged once it can answer (Section 9.3.3).
every_address_left_in_the_handshake_is_challenged_test() ->
    with_socket(fun(First, Sock1) ->
        with_socket(fun(Second, Sock2) ->
            S0 = unvalidated((server(2, 0))#state{remote_addr = First}),
            S1 = S0#state{hs = (S0#state.hs)#hs{amp_rx = 2400}},
            S2 = follow(?OTHER_IP, 100, follow(Second, 100, S1)),
            ?assertEqual({[], []}, {received(Sock1), received(Sock2)}),
            Hs = S2#state.hs,
            _ = quic_connection:challenge_after_handshake(
                S2#state{hs = Hs#hs{address_validated = true, tls_state = handshake_complete}}
            ),
            ?assertMatch([_ | _], received(Sock1)),
            ?assertMatch([_ | _], received(Sock2))
        end)
    end).

%% The client moved before its hello had fully arrived, when there were no
%% keys to challenge the address it left. That is done once it has completed
%% the handshake, under the limit that address had.
an_address_left_before_there_are_keys_is_challenged_test() ->
    with_socket(fun(First, Sock) ->
        S0 = unvalidated((server(2, 0))#state{remote_addr = First, app_keys = undefined}),
        S1 = S0#state{hs = (S0#state.hs)#hs{amp_rx = 1200, amp_tx = 100}},
        S2 = follow(?OTHER_IP, 1200, S1),
        ?assertMatch(
            [#path_state{remote_addr = First, bytes_received = 1200, bytes_sent = 100}],
            quic_connection_test_support:alt_paths(S2)
        ),
        ?assertEqual([], received(Sock)),
        S3 = completed(S2, server(2, 0)),
        [Challenge] = received(Sock),
        ?assert(byte_size(Challenge) >= 1200),
        [#path_state{bytes_sent = Sent, challenge_data = Data}] =
            quic_connection_test_support:alt_paths(S3),
        ?assertEqual(100 + byte_size(Challenge), Sent),
        %% The answer says the client is still there too: it stays where it is.
        S4 = quic_connection:handle_path_response(Data, S3),
        ?assertEqual(?OTHER_IP, S4#state.remote_addr),
        ?assertMatch(
            [#path_state{status = validated}], quic_connection_test_support:alt_paths(S4)
        )
    end).

%% With less received from there, the challenge is as small as that asks.
the_deferred_challenge_fits_the_limit_test() ->
    with_socket(fun(First, Sock) ->
        S0 = unvalidated((server(2, 0))#state{remote_addr = First, app_keys = undefined}),
        S1 = follow(?OTHER_IP, 1200, S0#state{hs = (S0#state.hs)#hs{amp_rx = 100}}),
        _ = completed(S1, server(2, 0)),
        ?assertMatch([D] when byte_size(D) =< 300, received(Sock))
    end).

%% However often the client moves, few of the addresses are remembered. One it
%% comes back to goes on with the bytes it had.
few_addresses_are_kept_before_there_are_keys_test() ->
    S0 = unvalidated((server(2, 0))#state{app_keys = undefined}),
    At = fun(N) -> {{127, 0, 0, 1}, 42000 + N} end,
    S1 = lists:foldl(fun(N, S) -> follow(At(N), 100, S) end, S0, lists:seq(1, 50)),
    ?assertEqual(
        [At(N) || N <- [49, 48, 47, 46]],
        [A || #path_state{remote_addr = A} <- quic_connection_test_support:alt_paths(S1)]
    ),
    S2 = S1#state{hs = (S1#state.hs)#hs{amp_tx = 300}},
    S3 = quic_connection:account_path_recv(At(50), undefined, 10, follow(At(51), 100, S2)),
    S4 = follow(At(50), 10, S3),
    ?assertEqual({110, 300}, {(S4#state.hs)#hs.amp_rx, (S4#state.hs)#hs.amp_tx}),
    ?assertNot(
        lists:keymember(
            At(50), #path_state.remote_addr, quic_connection_test_support:alt_paths(S4)
        )
    ).

%% The client's Finished comes from the address in use.
completed(#state{hs = Hs} = S, #state{app_keys = Keys}) ->
    Before = S#state{app_keys = Keys, hs = Hs#hs{address_validated = true, tls_state = finished}},
    Done = Before#state{hs = Hs#hs{address_validated = true, tls_state = handshake_complete}},
    quic_connection:challenge_completed(Before, Done).

%% The client probed from its validated address while it was being validated
%% at another: back there, no entry limits it.
going_back_leaves_no_limit_on_the_validated_address_test() ->
    #state{mig = Mig} = S1 = move(?OTHER_IP, server(5, 3)),
    Probed = #path_state{
        remote_addr = ?FIRST, status = validating, dcid = <<"spare-c1">>, bytes_received = 50
    },
    ?assertNotEqual(<<"spare-c1">>, S1#state.dcid),
    S2 = quic_connection:abandon_peer_validation(S1#state{mig = Mig#mig{alt_paths = [Probed]}}),
    ?assertEqual(?FIRST, S2#state.remote_addr),
    ?assertEqual(
        [?OTHER_IP], [
            A
         || #path_state{remote_addr = A} <- quic_connection_test_support:alt_paths(S2)
        ]
    ),
    ?assertEqual([], quic_connection_test_support:alt_paths(heard(S2))).

%% A probe from the address being validated on another socket is counted by
%% its own size.
a_probe_counts_its_own_size_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    #state{mig = Mig} =
        S1 = to_preferred(Via, ?FIRST, server(4, 3)),
    #state{mig = Counted} = quic_connection:account_path_recv(
        ?FIRST, Via, 60, S1#state{mig = Mig#mig{pass_rx = 9000}}
    ),
    ?assertEqual(60, Counted#mig.pass_rx),
    gen_udp:close(Via).

%% A probe kept until the handshake is complete is counted by its own size,
%% whatever the datagram that completes it.
a_kept_probe_counts_its_own_size_test() ->
    with_socket(fun(Addr, Sock) ->
        S0 = server(4, 2),
        #state{app_keys = {Keys, _}, cfg = #conn_cfg{scid = SCID}, hs = Hs, mig = Mig} = S0,
        #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = Keys,
        Probe = quic_aead:protect_short_packet(
            Cipher,
            Key,
            IV,
            HP,
            6,
            16#40,
            SCID,
            iolist_to_binary([quic_frame:encode({path_challenge, <<1:64>>}), <<0:64>>])
        ),
        S1 = quic_connection:replay_early_packets(S0#state{
            hs = Hs#hs{tls_state = handshake_complete, early_packets = [{app, Probe, Addr}]},
            mig = Mig#mig{pass_rx = 1300},
            current_packet_source = ?FIRST
        }),
        Sent = lists:sum([byte_size(D) || D <- received(Sock)]),
        ?assert(Sent > 0),
        ?assert(Sent =< 3 * byte_size(Probe)),
        ?assertEqual({?FIRST, 1300}, {S1#state.current_packet_source, (S1#state.mig)#mig.pass_rx})
    end).

%% Nor is it answered under the ID in use when it was sent to another of ours
%% than the client uses (Section 9.5), whatever that datagram was sent to.
a_kept_probe_counts_its_own_id_test() ->
    with_socket(fun(Addr, Sock) ->
        Kept = fun(OwnCID) ->
            #state{hs = Hs} = S = server(2, 0),
            Probe = packet(6, [{path_challenge, <<1:64>>}], OwnCID, S),
            #state{mig = Mig} = quic_connection:replay_early_packets(S#state{
                hs = Hs#hs{tls_state = handshake_complete, early_packets = [{app, Probe, Addr}]},
                current_packet_source = ?FIRST
            }),
            ?assertEqual(<<"own-cid0">>, Mig#mig.pass_dcid),
            length(received(Sock))
        end,
        ?assertEqual(1, Kept(<<"own-cid0">>)),
        ?assertEqual(0, Kept(<<"own-cid1">>))
    end).

%% More packets from the preferred address do not start its validation again
%% (Section 9.3): the client could never answer the last challenge in time.
a_validation_under_way_is_not_restarted_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Send = fun(S) ->
        to_preferred(Via, ?FIRST, S)
    end,
    S1 = Send(server(4, 3)),
    #path_state{challenge_data = Data, dcid = DCID} =
        quic_connection_test_support:pending_peer_path(S1),
    S2 = Send(Send(S1)),
    ?assertMatch(
        #path_state{challenge_data = Data, dcid = DCID},
        quic_connection_test_support:pending_peer_path(S2)
    ),
    ?assertEqual([], retired(S2)),
    ?assertEqual(Via, (answered_at(Via, Data, S2))#state.socket),
    gen_udp:close(Via).

%% A client on its way to the preferred address moves again before it
%% answered there: the ID of the path that ends is retired.
the_id_of_a_replaced_path_is_retired_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    To = fun(Port, S) ->
        to_preferred(Via, {{127, 0, 0, 1}, Port}, S)
    end,
    ID = fun(S) -> (quic_connection_test_support:pending_peer_path(S))#path_state.dcid end,
    S1 = To(40011, server(4, 3)),
    ?assertEqual([], retired(S1)),
    S2 = To(40012, S1),
    ?assertEqual([ID(S1)], retired(S2)),
    ?assertNotEqual(ID(S1), ID(S2)),
    gen_udp:close(Via).

%% A client that probes the preferred address from many ports under the same
%% server CID reuses its preferred-address peer CID instead of burning one per
%% port, so even with active_connection_id_limit = 2 it is answered from every
%% port and followed on the very first non-probing packet.
probing_preferred_address_from_many_ports_same_cid_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    Ports = [{{127, 0, 0, 1}, 42000 + N} || N <- lists:seq(1, 8)],
    S1 = lists:foldl(
        fun({PN, Addr}, S) ->
            quic_connection:server_recv_pass(
                [packet(PN, [{path_challenge, <<PN:64>>}], <<"own-cid1">>, S)], Addr, Via, S
            )
        end,
        connected(server(2, 1)),
        lists:zip(lists:seq(1, 8), Ports)
    ),
    LastPort = lists:last(Ports),
    ?assertEqual([], retired(S1)),
    S2 = quic_connection:server_recv_pass(
        [packet(9, [ping], <<"own-cid1">>, S1)], LastPort, Via, S1
    ),
    #path_state{remote_addr = LastPort, via = Via, challenge_data = Data} =
        quic_connection_test_support:pending_peer_path(S2),
    S3 = quic_connection:server_recv_pass(
        [packet(10, [{path_response, Data}], <<"own-cid1">>, S2)], LastPort, Via, S2
    ),
    gen_udp:close(Via),
    ?assertEqual({Via, LastPort}, {S3#state.socket, S3#state.remote_addr}).

%% When a client probes from many ports using distinct server CIDs and runs
%% out of peer CIDs, the server retires the oldest probed path's CID instead
%% of leaving it pinned forever, and still remembers the preferred address was
%% probed so the client is followed on its first non-probing packet once it
%% provides a fresh CID.
probing_preferred_address_evicts_and_follows_without_delay_test() ->
    {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
    S0 = connected(server(2, 1)),
    %% Port 1 probes under own-cid1 and pins spare-c1 in alt_paths.
    S1 = quic_connection:server_recv_pass(
        [packet(1, [{path_challenge, <<1:64>>}], <<"own-cid1">>, S0)],
        {{127, 0, 0, 1}, 43001},
        Via,
        S0
    ),
    ?assertEqual([], retired(S1)),
    %% Port 2 probes under own-cid2 with no spare CID left: Port 1 is evicted
    %% and spare-c1 is retired so the client can issue a replacement.
    S2 = quic_connection:server_recv_pass(
        [packet(2, [{path_challenge, <<2:64>>}], <<"own-cid2">>, S1)],
        {{127, 0, 0, 1}, 43002},
        Via,
        S1
    ),
    ?assertEqual([<<"spare-c1">>], retired(S2)),
    ?assertEqual([], quic_connection_test_support:alt_paths(S2)),
    %% Client gives a fresh CID and sends its first non-probing packet under
    %% own-cid3 to the preferred address: followed immediately (no 3-packet
    %% HOME_MOVES_AFTER delay).
    S3 = new_id(2, 0, S2),
    S4 = quic_connection:server_recv_pass(
        [packet(3, [ping], <<"own-cid3">>, S3)], {{127, 0, 0, 1}, 43003}, Via, S3
    ),
    ?assertMatch(
        #path_state{remote_addr = {{127, 0, 0, 1}, 43003}, via = Via, dcid = <<"spare-c2">>},
        quic_connection_test_support:pending_peer_path(S4)
    ),
    gen_udp:close(Via).

%%====================================================================
%% Estimates (Section 9.4)
%%====================================================================

another_ip_validated_behind_a_pending_move_starts_anew_test() ->
    lists:foreach(
        fun({Addr, Fresh}) ->
            S1 = move(Addr, grown(server(6, 3))),
            #path_state{challenge_data = Data} = quic_connection_test_support:pending_peer_path(S1),
            {ok, Via} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}]),
            S2 = to_preferred(Via, Addr, S1),
            S3 = quic_connection:handle_path_response(Data, S2),
            ?assertEqual(undefined, (S3#state.mig)#mig.validated_addr),
            ?assertEqual(Fresh, cwnd(S3) =:= cwnd(server(1, 0))),
            gen_udp:close(Via)
        end,
        [{?OTHER_IP, true}, {{{127, 0, 0, 1}, 40007}, false}]
    ).

%%====================================================================
%% Helpers
%%====================================================================

%% A server with a validated client on ?FIRST that gave it Spares more IDs
%% and may hold Limit of them.
server(Limit, Spares) ->
    S0 = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    Pool0 = (S0#state.cid_pool_state)#cid_pool_state{local_active_limit = max(2, Limit)},
    S = S0#state{
        remote_addr = ?FIRST,
        %% Not this process: other modules look for the same messages in it.
        owner = quic_connection_test_support:idle_owner(),
        cid_pool_state = Pool0,
        pmtu_state = quic_pmtu:new(),
        hs = (S0#state.hs)#hs{address_validated = true}
    },
    lists:foldl(fun(N, Acc) -> new_id(N, 0, Acc) end, S, lists:seq(1, Spares)).

new_id(N, RetirePrior, State) ->
    CID = <<"spare-c", (integer_to_binary(N))/binary>>,
    quic_connection:process_frame(
        app, {new_connection_id, N, RetirePrior, CID, crypto:strong_rand_bytes(16)}, State
    ).

unvalidated(#state{hs = Hs} = State) ->
    State#state{hs = Hs#hs{address_validated = false, amp_rx = 0, amp_tx = 0}}.

move(Addr, State) -> move(Addr, 5000, State).

%% The client moves there under another ID of ours, which a NAT does not do.
migrate(Addr, State) -> migrate(Addr, <<"own-cid1">>, State).

migrate(Addr, OwnCID, #state{mig = Mig} = State) ->
    move(Addr, State#state{mig = Mig#mig{pass_dcid = OwnCID}}).

move(Addr, Size, State) -> quic_connection:maybe_handle_address_change(Addr, Size, State).

%% A 1-RTT packet from Addr, sent to a second ID of ours or to OwnCID.
arrives(PN, Frames, Addr, State) -> arrives(PN, Frames, <<"own-cid1">>, Addr, State).

arrives(PN, Frames, OwnCID, Addr, State) ->
    quic_connection:server_recv_pass(
        [packet(PN, Frames, OwnCID, State)], Addr, undefined, State
    ).

%% The client moves to the preferred address, which it sends to another ID of
%% ours (Section 9.5).
to_preferred(Via, Addr, #state{mig = Mig} = State) ->
    quic_connection:maybe_handle_address_change(
        {path, Via, Addr}, 1200, State#state{mig = Mig#mig{pass_dcid = <<"own-cid1">>}}
    ).

%% The client answers from there, under that ID.
answered_at(Via, Data, #state{mig = Mig} = State) ->
    quic_connection:handle_path_response(Data, State#state{
        current_packet_via = Via, mig = Mig#mig{pass_dcid = <<"own-cid1">>}
    }).

%% The client is heard at the address in use.
heard(State) -> quic_connection:forget_failed_paths(State).

connected(#state{hs = Hs} = State) ->
    State#state{hs = Hs#hs{tls_state = handshake_complete}}.

packet(PN, Frames, OwnCID, #state{app_keys = {Keys, _}}) ->
    #crypto_keys{key = Key, iv = IV, hp = HP, cipher = Cipher} = Keys,
    Payload = iolist_to_binary([[quic_frame:encode(F) || F <- Frames], <<0:(8 * 1200)>>]),
    quic_aead:protect_short_packet(Cipher, Key, IV, HP, PN, 16#40, OwnCID, Payload).

%% A newer Initial of Size bytes comes from Addr during the handshake.
follow(Addr, Size, #state{hs = #hs{pn_initial = PN} = Hs} = Before) ->
    Next = [N + 1 || N <- [PN#pn_space.largest_recv], is_integer(N)] ++ [9],
    After = Before#state{hs = Hs#hs{pn_initial = PN#pn_space{largest_recv = hd(Next)}}},
    quic_connection:follow_handshake_peer(Addr, Size, Before, After).

retired(#state{cid_pool_state = Pool}) ->
    [C || #cid_entry{status = retired, cid = C} <- quic_cid:peer_entries(Pool)].

grown(#state{cc_state = CC} = State) ->
    State#state{cc_state = quic_cc:on_packets_acked(quic_cc:on_packet_sent(CC, 12000), 12000)}.

cwnd(#state{cc_state = CC}) -> quic_cc:cwnd(CC).

with_socket(F) ->
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Sock),
    try
        F({{127, 0, 0, 1}, Port}, Sock)
    after
        gen_udp:close(Sock)
    end.

received(Sock) -> quic_connection_test_support:datagrams(Sock).
