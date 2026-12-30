%%% -*- erlang -*-
%%%
%%% What a peer sends does not pile up in the mailbox of an HTTP/3 owner
%%% that has stopped reading it (`max_owner_queue').

-module(quic_h3_slow_owner_tests).

-include_lib("eunit/include/eunit.hrl").

-define(MAX, 100).

%% Each request opened and cancelled is a few messages for the owner. The
%% peer gets no more streams until the owner has caught up.
cancelled_requests_wait_for_the_owner_test_() ->
    {timeout, 60, fun() ->
        with_server(#{quic_opts => #{max_owner_queue => ?MAX}}, fun(Client, Owner) ->
            Opened = open_and_cancel(Client, 5000, 0),
            ?assert(Opened > ?MAX div 4),
            Held = settled(Owner, -1),
            %% The streams granted before the owner fell behind: 100, and the
            %% 50 of a grant on its way.
            ?assert(Held > ?MAX),
            ?assert(Held =< ?MAX + 4 * 150),
            ?assertEqual(stream_limit, open_error(Client)),
            %% It reads again, and requests open again.
            Owner ! {read, self()},
            ?assert(opens_again(Client, 100))
        end)
    end}.

%% quic_h3 names the owner it was given; the listener and the connection
%% process only discard the events.
who_is_waited_for_test_() ->
    [
        {spawn, fun() ->
            App = spawn(fun() -> ok end),
            ?assertEqual(App, quic_connection_test_support:waited_for(App, Listener)),
            ?assertEqual(true, quic_connection_test_support:waited_for(self(), Listener)),
            ?assertEqual(true, quic_connection_test_support:waited_for(Listener, Listener))
        end}
     || Listener <- [spawn(fun() -> ok end)]
    ].

%% The process that calls quic_h3:connect/3 is the application.
a_client_waits_for_its_caller_test_() ->
    {timeout, 30, fun() ->
        with_server(#{}, fun(Client, _Owner) ->
            Quic = quic_h3:get_quic_conn(Client),
            ?assertEqual(self(), quic_connection_test_support:waited_for(Quic))
        end)
    end}.

%% A server may send any number of tickets.
tickets_wait_for_no_one_test_() ->
    {spawn, fun() ->
        Fake = spawn(fun() ->
            receive
                stop -> ok
            end
        end),
        {ok, Conn} = gen_statem:start(
            quic_h3_connection, {server, Fake, #{max_owner_queue => ?MAX}, self()}, []
        ),
        [Conn ! {quic, Fake, {session_ticket, N}} || N <- lists:seq(1, 1000)],
        _ = sys:get_state(Conn),
        {message_queue_len, Len} = process_info(self(), message_queue_len),
        ?assertEqual(?MAX + 1, Len),
        exit(Conn, kill),
        Fake ! stop
    end}.

a_bad_limit_is_refused_test_() ->
    [
        ?_assertEqual(
            {error, {bad_opts, {max_owner_queue, Bad}}},
            quic_h3:accept(self(), #{max_owner_queue => Bad})
        )
     || Bad <- [0, -1, bogus]
    ].

%%====================================================================
%% Helpers
%%====================================================================

%% A server whose connections are owned by a process that reads nothing
%% until it is told to.
with_server(Extra, F) ->
    {ok, _} = application:ensure_all_started(quic),
    Owner = spawn(fun unread/0),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = list_to_atom("h3_slow_owner_" ++ integer_to_list(erlang:unique_integer([positive]))),
    Opts = #{
        cert => Cert,
        key => Key,
        connection_handler => fun(_) -> #{owner => Owner, handler => none} end
    },
    {ok, _} = quic_h3:start_server(Name, 0, maps:merge(Opts, Extra)),
    try
        {ok, Port} = quic:get_server_port(Name),
        {ok, Client} = quic_h3:connect("127.0.0.1", Port, #{verify => false, sync => true}),
        F(Client, Owner),
        quic_h3:close(Client)
    after
        exit(Owner, kill),
        quic_h3:stop_server(Name)
    end.

unread() ->
    receive
        {read, _} -> read()
    end.

read() ->
    receive
        _ -> read()
    end.

open_and_cancel(_Client, 0, Opened) ->
    Opened;
open_and_cancel(Client, Left, Opened) ->
    case open(Client) of
        {ok, Id} ->
            ok = quic_h3:cancel(Client, Id),
            open_and_cancel(Client, Left - 1, Opened + 1);
        {error, stream_limit} ->
            %% Longer than a grant takes to arrive when nothing holds it.
            case wait_open(Client, 100) of
                true -> open_and_cancel(Client, Left - 1, Opened + 1);
                false -> Opened
            end
    end.

wait_open(_Client, 0) ->
    false;
wait_open(Client, N) ->
    timer:sleep(10),
    case open(Client) of
        {ok, Id} ->
            ok = quic_h3:cancel(Client, Id),
            true;
        {error, stream_limit} ->
            wait_open(Client, N - 1)
    end.

opens_again(Client, N) -> wait_open(Client, N).

open_error(Client) ->
    {error, Reason} = open(Client),
    Reason.

open(Client) ->
    quic_h3:request(
        Client,
        [
            {<<":method">>, <<"POST">>},
            {<<":scheme">>, <<"https">>},
            {<<":authority">>, <<"localhost">>},
            {<<":path">>, <<"/">>}
        ],
        #{end_stream => false}
    ).

settled(Pid, Last) ->
    timer:sleep(200),
    case process_info(Pid, message_queue_len) of
        {message_queue_len, Last} -> Last;
        {message_queue_len, Len} -> settled(Pid, Len)
    end.
