%%% -*- erlang -*-
%%%
%%% A NEW_TOKEN token skips the Retry for one connection (RFC 9000
%%% Section 8.1.4). A client that sends it again is not dropped: it gets
%%% a Retry, as a client without a token does.

-module(quic_new_token_once_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(SECRET, <<"a-32-byte-secret-for-hmac-tests!">>).
-define(IP, {127, 0, 0, 1}).
-define(MAX_AGE, 600000).

token_used_again_gets_a_retry_test_() ->
    [
        {timeout, 30, fun() -> token_used_again_gets_a_retry(Pool, Opts) end}
     || Pool <- [1, 2],
        Opts <- [
            #{address_validation => always},
            #{address_validation => fun(_Addr) -> true end},
            %% Always busy, so `never' asks for a token too.
            #{address_validation => never, max_unvalidated_connections => 0}
        ]
    ].

token_used_again_gets_a_retry(Pool, Extra) ->
    with_server(Extra#{pool_size => Pool}, fun(Port) ->
        Token = quic_address_token:encode_new_token(?SECRET, {?IP, 4433}, now_ms()),
        ?assertEqual(accepted, send_initial(Port, Token)),
        ?assertEqual(retry, send_initial(Port, Token)),
        %% From other ports, so other listeners of the pool get it too.
        [?assertEqual(retry, send_initial(Port, Token)) || _ <- lists:seq(1, 8)],
        Other = quic_address_token:encode_new_token(?SECRET, {?IP, 4434}, now_ms()),
        ?assertEqual(accepted, send_initial(Port, Other))
    end).

%% A client reconnects with the token of each connection before.
client_reconnects_test_() ->
    {timeout, 30, fun() ->
        with_server(#{address_validation => always}, fun(Port) ->
            [?assertEqual(connected, connect(Port)) || _ <- lists:seq(1, 3)]
        end)
    end}.

expired_tokens_leave_the_table_test() ->
    Used = quic_address_token:new_used([]),
    Now = now_ms(),
    Token = quic_address_token:encode_new_token(?SECRET, {?IP, 1}, Now - 1999),
    ?assert(first_use_of(Used, Token, 60000)),
    ?assertNot(first_use_of(Used, Token, 60000)),
    [?assert(first_use(Used, Now - 2000 + N, 60000)) || N <- lists:seq(2, 50)],
    ?assertEqual(50, ets:info(Used, size)),
    [?assert(first_use(Used, Now + N, 1000)) || N <- lists:seq(1, 50)],
    ?assertEqual(50, ets:info(Used, size)).

%% A full table makes a token count as absent; it does not grow.
full_table_test() ->
    Used = quic_address_token:new_used([]),
    Now = now_ms(),
    Max = fill(Used, Now, 0),
    ?assert(Max < 100000),
    ?assertNot(first_use(Used, Now + Max + 1, 60000)),
    ?assertEqual(Max, ets:info(Used, size)),
    ?assert(first_use(Used, Now + Max + 1, -1000000)).

fill(_Used, _Now, 100000) ->
    100000;
fill(Used, Now, N) ->
    case first_use(Used, Now + N, 60000) of
        true -> fill(Used, Now, N + 1);
        false -> N
    end.

first_use(Used, Ts, MaxAge) ->
    Token = quic_address_token:encode_new_token(?SECRET, {?IP, 1}, Ts),
    first_use_of(Used, Token, MaxAge).

first_use_of(Used, Token, MaxAge) ->
    {ok, Decoded} = quic_address_token:decode(?SECRET, Token),
    quic_address_token:first_use(Used, Token, Decoded, MaxAge).

%% What an Initial with this token gets: a Retry, or a connection.
send_initial(Port, Token) ->
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}]),
    DCID = crypto:strong_rand_bytes(8),
    Head =
        <<16#C0, ?QUIC_VERSION_1:32, 8, DCID/binary, 8, "client01",
            (quic_varint:encode(byte_size(Token)))/binary, Token/binary>>,
    Rest = 1200 - byte_size(Head) - 2,
    ok = gen_udp:send(
        Sock, ?IP, Port, <<Head/binary, (quic_varint:encode(Rest))/binary, 0:(Rest * 8)>>
    ),
    try
        await(Sock, DCID, 100)
    after
        gen_udp:close(Sock)
    end.

await(_Sock, _DCID, 0) ->
    nothing;
await(Sock, DCID, Tries) ->
    case gen_udp:recv(Sock, 0, 20) of
        {ok, {_, _, <<1:1, 1:1, 3:2, _:4, ?QUIC_VERSION_1:32, _/binary>>}} ->
            retry;
        {error, timeout} ->
            case routed(DCID) of
                true -> accepted;
                false -> await(Sock, DCID, Tries - 1)
            end
    end.

routed(DCID) ->
    lists:any(
        fun(T) ->
            ets:info(T, name) =:= quic_pool_connections andalso ets:member(T, DCID)
        end,
        ets:all()
    ).

connect(Port) ->
    {ok, Conn} = quic:connect(
        <<"127.0.0.1">>, Port, #{verify => false, alpn => [<<"echo">>]}, self()
    ),
    Result =
        receive
            {quic, Conn, {connected, _}} -> connected;
            {quic, Conn, {closed, Reason}} -> {closed, Reason}
        after 5000 -> timeout
        end,
    quic:close(Conn, normal),
    Result.

with_server(Extra, Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Opts = #{cert => Cert, key => Key, alpn => [<<"echo">>], reset_secret => ?SECRET},
    {ok, _} = quic:start_server(?MODULE, 0, maps:merge(Opts, Extra)),
    {ok, Port} = quic:get_server_port(?MODULE),
    try
        Fun(Port)
    after
        quic:stop_server(?MODULE)
    end.

now_ms() ->
    erlang:system_time(millisecond).
