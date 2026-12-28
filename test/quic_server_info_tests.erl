%%% -*- erlang -*-
%%%
%%% quic:get_server_info/1 is a monitoring call, and the registry behind
%%% it is readable by any process on the node. Neither holds the
%%% listener's private key or its PSKs.

-module(quic_server_info_tests).

-include_lib("eunit/include/eunit.hrl").

-define(SECRET, <<"this-is-a-32-byte-test-secret!!!">>).

server_info_holds_no_credentials_test() ->
    {ok, #{name := Name} = Server} = quic_test_echo_server:start(#{
        psks => #{<<"id">> => ?SECRET}
    }),
    try
        {ok, #{opts := Opts, port := Port}} = quic:get_server_info(Name),
        ?assert(is_integer(Port)),
        ?assert(is_binary(maps:get(cert, Opts))),
        ?assertEqual(quic_redact:value(key), maps:get(key, Opts)),
        ?assertEqual(quic_redact:value(psks), maps:get(psks, Opts)),
        Text = iolist_to_binary(io_lib:format("~p", [ets:tab2list(quic_server_registry_tab)])),
        ?assertEqual(nomatch, binary:match(Text, ?SECRET))
    after
        quic_test_echo_server:stop(Server)
    end.
