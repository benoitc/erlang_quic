%%% -*- erlang -*-
%%%
%%% A status report or crash report of an HTTP/3 connection holds what
%%% the connection is working on: decoded fields, buffered body data,
%%% queued calls. Those can carry credentials, so the report shows their
%%% sizes and none of their content.

-module(quic_h3_status_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic_h3.hrl").

-define(TOKEN, <<"Bearer token-marker">>).
-define(BODY, <<"body-marker">>).

status_shows_sizes_not_content_test() ->
    Stream = #h3_stream{
        id = 0,
        type = request,
        state = open,
        method = <<"GET">>,
        headers = [{<<"authorization">>, ?TOKEN}]
    },
    Status = quic_h3_connection:format_status(#{
        state => connected,
        data => {state, #{0 => Stream}, #{0 => {[?BODY], byte_size(?BODY), false}}},
        queue => [{{call, from}, {request, [{<<"cookie">>, ?TOKEN}], ?BODY}}],
        postponed => [],
        log => []
    }),
    Text = iolist_to_binary(io_lib:format("~p", [Status])),
    ?assertEqual(nomatch, binary:match(Text, <<"token-marker">>)),
    ?assertEqual(nomatch, binary:match(Text, ?BODY)),
    #{data := {state, #{0 := Shown}, Buffers}, state := connected} = Status,
    ?assertEqual(open, Shown#h3_stream.state),
    ?assertEqual(
        [{{bytes, 13}, {bytes, byte_size(?TOKEN)}}], Shown#h3_stream.headers
    ),
    ?assertEqual(#{0 => {[{bytes, byte_size(?BODY)}], byte_size(?BODY), false}}, Buffers).
