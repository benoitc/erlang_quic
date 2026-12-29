%%% -*- erlang -*-
%%%
%%% QUIC Distribution Tickets Unit Tests
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%

-module(quic_dist_tickets_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").

%%====================================================================
%% Test Fixtures
%%====================================================================

setup() ->
    %% When the quic application is running, quic_dist_tickets is
    %% already started under quic_dist_sup. Reuse the supervised
    %% instance in that case; otherwise start a standalone one.
    case whereis(quic_dist_tickets) of
        undefined ->
            {ok, Pid} = quic_dist_tickets:start_link(),
            {started, Pid};
        Pid ->
            {existing, Pid}
    end.

cleanup({started, Pid}) ->
    %% We started it, so we own its lifecycle.
    try
        gen_server:stop(Pid)
    catch
        _:_ -> ok
    end,
    ok;
cleanup({existing, _Pid}) ->
    %% Supervised by quic_dist_sup; leave it running.
    ok.

%%====================================================================
%% Store and Lookup Tests
%%====================================================================

store_lookup_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Store and lookup a ticket", fun() ->
                Node = 'test@localhost',
                Ticket = #{ticket => <<"session_data">>, lifetime => 3600},

                %% Store ticket
                ok = quic_dist_tickets:store(Node, Ticket),

                %% Small delay for async cast to complete
                timer:sleep(50),

                %% Lookup should succeed
                {ok, Retrieved} = quic_dist_tickets:lookup(Node),
                ?assertEqual(Ticket, Retrieved)
            end}
        ]
    end}.

lookup_not_found_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Lookup non-existent node returns not_found", fun() ->
                Result = quic_dist_tickets:lookup('nonexistent@node'),
                ?assertEqual({error, not_found}, Result)
            end}
        ]
    end}.

delete_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Delete a ticket", fun() ->
                Node = 'delete_test@localhost',
                Ticket = #{ticket => <<"to_delete">>},

                %% Store and verify
                ok = quic_dist_tickets:store(Node, Ticket),
                timer:sleep(50),
                {ok, _} = quic_dist_tickets:lookup(Node),

                %% Delete
                ok = quic_dist_tickets:delete(Node),

                %% Verify deleted
                ?assertEqual({error, not_found}, quic_dist_tickets:lookup(Node))
            end}
        ]
    end}.

%%====================================================================
%% Expiry Tests
%%====================================================================

%% A ticket is kept for the lifetime the server advertised, counted from
%% when it was received.
expiry_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Within its lifetime", fun() ->
                Ticket = ticket(86400, 86400 - 60),
                ?assertEqual({ok, Ticket}, store_and_lookup(Ticket))
            end},
            {"Past its lifetime", fun() ->
                ?assertEqual({error, expired}, store_and_lookup(ticket(86400, 86400 + 1)))
            end}
        ]
    end}.

ticket(Lifetime, Age) ->
    #session_ticket{
        server_name = <<"localhost">>,
        ticket = <<"ticket">>,
        lifetime = Lifetime,
        age_add = 0,
        nonce = <<0>>,
        resumption_secret = <<0:256>>,
        max_early_data = 0,
        received_at = erlang:system_time(second) - Age,
        cipher = aes_128_gcm
    }.

store_and_lookup(Ticket) ->
    Node = 'expiry_test@localhost',
    ok = quic_dist_tickets:store(Node, Ticket),
    _ = sys:get_state(quic_dist_tickets),
    quic_dist_tickets:lookup(Node).

cleanup_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Cleanup doesn't crash", fun() ->
                ok = quic_dist_tickets:cleanup()
            end}
        ]
    end}.

%%====================================================================
%% Multiple Nodes Test
%%====================================================================

multiple_nodes_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Store and lookup multiple nodes", fun() ->
                Nodes = [
                    {'node1@host1', #{ticket => <<"ticket1">>}},
                    {'node2@host2', #{ticket => <<"ticket2">>}},
                    {'node3@host3', #{ticket => <<"ticket3">>}}
                ],

                %% Store all
                lists:foreach(
                    fun({Node, Ticket}) ->
                        ok = quic_dist_tickets:store(Node, Ticket)
                    end,
                    Nodes
                ),

                timer:sleep(50),

                %% Verify all
                lists:foreach(
                    fun({Node, Ticket}) ->
                        {ok, Retrieved} = quic_dist_tickets:lookup(Node),
                        ?assertEqual(Ticket, Retrieved)
                    end,
                    Nodes
                )
            end}
        ]
    end}.

%%====================================================================
%% Update Test
%%====================================================================

update_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(_Pid) ->
        [
            {"Update an existing ticket", fun() ->
                Node = 'update_test@localhost',
                Ticket1 = #{ticket => <<"original">>},
                Ticket2 = #{ticket => <<"updated">>},

                %% Store original
                ok = quic_dist_tickets:store(Node, Ticket1),
                timer:sleep(50),

                %% Update
                ok = quic_dist_tickets:store(Node, Ticket2),
                timer:sleep(50),

                %% Verify updated
                {ok, Retrieved} = quic_dist_tickets:lookup(Node),
                ?assertEqual(Ticket2, Retrieved)
            end}
        ]
    end}.
