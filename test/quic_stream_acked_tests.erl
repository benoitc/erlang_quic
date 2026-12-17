%%% -*- erlang -*-
%%%
%%% quic:notify_stream_acked/2 over a real connection: the owner is told once
%%% the peer has acknowledged all of a stream's data up to its FIN
%%% (RFC 9000 Section 3.1, "Data Recvd"), and only when it asked.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_stream_acked_tests).

-include_lib("eunit/include/eunit.hrl").

stream_acked_test_() ->
    {setup,
        fun() ->
            {ok, Server} = quic_test_echo_server:start(),
            Server
        end,
        fun quic_test_echo_server:stop/1, fun(Server) ->
            [
                {"a stream that asked is told once", {timeout, 30, fun() -> told_once(Server) end}},
                {"a stream that did not ask is not told",
                    {timeout, 30, fun() -> not_asked(Server) end}},
                {"a stream reset before its FIN is not told",
                    {timeout, 30, fun() -> reset(Server) end}}
            ]
        end}.

told_once(Server) ->
    Conn = connect(Server),
    try
        {ok, Asked} = quic:open_stream(Conn),
        ok = quic:notify_stream_acked(Conn, Asked),
        ok = quic:send_data(Conn, Asked, binary:copy(<<"x">>, 50000), true),
        ?assertEqual(ok, await_acked(Conn, Asked)),
        %% Not again, and the finished stream no longer takes the request.
        ?assertEqual(none, next_acked(Conn, 500)),
        ?assertEqual({error, unknown_stream}, quic:notify_stream_acked(Conn, Asked))
    after
        quic:safe_close(Conn)
    end.

not_asked(Server) ->
    Conn = connect(Server),
    try
        {ok, Quiet} = quic:open_stream(Conn),
        ok = quic:send_data(Conn, Quiet, <<"hello">>, true),
        %% A stream that asked, sent after it, is told: the acknowledgement
        %% of the first has come by then.
        {ok, Asked} = quic:open_stream(Conn),
        ok = quic:notify_stream_acked(Conn, Asked),
        ok = quic:send_data(Conn, Asked, <<"hello">>, true),
        ?assertEqual(ok, await_acked(Conn, Asked)),
        ?assertEqual(none, next_acked(Conn, 500))
    after
        quic:safe_close(Conn)
    end.

reset(Server) ->
    Conn = connect(Server),
    try
        {ok, Reset} = quic:open_stream(Conn),
        ok = quic:notify_stream_acked(Conn, Reset),
        ok = quic:send_data(Conn, Reset, <<"hello">>, false),
        ok = quic:reset_stream(Conn, Reset, 7),
        %% The stream is done, so it takes no request any more.
        ?assertMatch({error, _}, quic:notify_stream_acked(Conn, Reset)),
        %% Another one, to be sure the connection had time to be told.
        {ok, Asked} = quic:open_stream(Conn),
        ok = quic:notify_stream_acked(Conn, Asked),
        ok = quic:send_data(Conn, Asked, <<"hello">>, true),
        ?assertEqual(ok, await_acked(Conn, Asked)),
        ?assertEqual(none, next_acked(Conn, 500))
    after
        quic:safe_close(Conn)
    end.

connect(#{port := Port}) ->
    {ok, Conn} = quic:connect("127.0.0.1", Port, quic_test_echo_server:client_opts(), self()),
    receive
        {quic, Conn, {connected, _}} -> Conn
    after 5000 -> error(not_connected)
    end.

%% The next stream_acked message, or none after Timeout ms.
next_acked(Conn, Timeout) ->
    receive
        {quic, Conn, {stream_acked, StreamId}} -> {acked, StreamId};
        {quic, Conn, _Other} -> next_acked(Conn, Timeout)
    after Timeout -> none
    end.

await_acked(Conn, StreamId) ->
    case next_acked(Conn, 10000) of
        {acked, StreamId} -> ok;
        Other -> {unexpected, Other}
    end.
