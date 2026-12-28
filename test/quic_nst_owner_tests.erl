%%% -*- erlang -*-
%%%
%%% A server may send any number of NewSessionTickets (RFC 9846 Section
%%% 4.7.1). The client keeps each one, and tells its owner only while
%%% the owner keeps up with its mailbox.

-module(quic_nst_owner_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

ticket_reaches_an_owner_that_keeps_up_test() ->
    Owner = owner(0),
    S = receive_ticket(Owner),
    ?assertMatch([_], tickets(Owner)),
    ?assertMatch({ok, _}, quic_ticket:lookup_ticket(<<"example">>, (S#state.hs)#hs.ticket_store)).

ticket_skips_an_owner_behind_test() ->
    Owner = owner(2),
    S = receive_ticket(Owner),
    ?assertEqual([], tickets(Owner)),
    ?assertMatch({ok, _}, quic_ticket:lookup_ticket(<<"example">>, (S#state.hs)#hs.ticket_store)).

%% An external PSK authenticated the server, and no certificate was
%% checked, so the ticket must not resume on a connection that checks one.
ticket_of_a_psk_connection_is_unverified_test() ->
    Psk = {<<"id">>, binary:copy(<<2>>, 32)},
    ?assertEqual(unverified, verified_by(#{external_psk => Psk})),
    ?assertEqual(system, verified_by(#{external_psk => undefined})).

verified_by(#{external_psk := Psk}) ->
    Owner = owner(0),
    _ = receive_ticket(Owner, Psk),
    [#session_ticket{verified_by = VerifiedBy}] = tickets(Owner),
    VerifiedBy.

receive_ticket(Owner) ->
    receive_ticket(Owner, undefined).

receive_ticket(Owner, Psk) ->
    Body = <<7200:32, 0:32, 4, "nonc", 4:16, "tick", 0:16>>,
    S0 = quic_connection_test_support:with_keys_and_socket(
        quic_connection_test_support:state_for_role(client)
    ),
    #state{hs = HS, cfg = Cfg} = S0,
    quic_connection:process_tls_messages(
        app, <<4, (byte_size(Body)):24, Body/binary>>, S0#state{
            owner = Owner,
            alpn = <<"h3">>,
            cfg = Cfg#conn_cfg{max_owner_queue = 1, verify = true, external_psk = Psk},
            hs = HS#hs{
                tls_state = handshake_complete,
                server_name = <<"example">>,
                master_secret = binary:copy(<<1>>, 32),
                tls_transcript = <<"transcript">>
            }
        }
    ).

%% An owner holding Fillers unread messages, reading nothing until asked.
owner(Fillers) ->
    Pid = spawn(fun() ->
        receive
            {report, From} ->
                {messages, Msgs} = process_info(self(), messages),
                From ! {tickets, [T || {quic, _, {session_ticket, T}} <- Msgs]}
        end
    end),
    [Pid ! filler || _ <- lists:seq(1, Fillers)],
    Pid.

tickets(Owner) ->
    Owner ! {report, self()},
    receive
        {tickets, Ts} -> Ts
    after 5000 -> timeout
    end.
