%%% -*- erlang -*-
%%%
%%% A client echoes a Retry token at once, so a server accepts one only
%%% for a short time (RFC 9000 Section 8.1.3). NEW_TOKEN tokens keep the
%%% configured lifetime. An Initial whose Token field cannot be read gets
%%% neither a Retry nor a connection.

-module(quic_retry_token_age_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(SECRET, binary:copy(<<7>>, 32)).
-define(ADDR, {{127, 0, 0, 1}, 40000}).
-define(MAX_AGE, 600000).

fresh_retry_token_accepted_test() ->
    Token = quic_address_token:encode_retry(?SECRET, ?ADDR, <<"odcid123">>, now_ms() - 1000),
    ?assertMatch({spawn_validated, <<"odcid123">>, _}, decide(Token)).

old_retry_token_refused_test() ->
    Token = quic_address_token:encode_retry(?SECRET, ?ADDR, <<"odcid123">>, now_ms() - 60000),
    ?assertMatch({send_retry, _, _}, decide(Token)).

unreadable_token_dropped_test() ->
    <<Head:23/binary, _/binary>> = initial(<<>>),
    Overlong = <<Head/binary, 16#7f, 16#ff, 0:(1200 * 8)>>,
    ?assertEqual(
        drop,
        quic_listener:decide_address_validation(
            Overlong, ?QUIC_VERSION_1, ?ADDR, ?SECRET, always, ?MAX_AGE, used()
        )
    ).

decide(Token) ->
    quic_listener:decide_address_validation(
        initial(Token), ?QUIC_VERSION_1, ?ADDR, ?SECRET, always, ?MAX_AGE, used()
    ).

initial(Token) ->
    DCID = <<"retried1">>,
    SCID = <<"client01">>,
    TokenLen = quic_varint:encode(byte_size(Token)),
    <<16#C0, ?QUIC_VERSION_1:32, (byte_size(DCID)), DCID/binary, (byte_size(SCID)), SCID/binary,
        TokenLen/binary, Token/binary, 0, 0>>.

used() ->
    quic_address_token:new_used([]).

now_ms() ->
    erlang:system_time(millisecond).
