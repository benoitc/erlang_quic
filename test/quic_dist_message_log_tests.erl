%%% -*- erlang -*-
%%%
%%% The distribution controller logs what it does with a message, and
%%% none of the message: the bytes are node traffic, and a log collector
%%% is not a node.

-module(quic_dist_message_log_tests).

-export([log/2]).

-include_lib("eunit/include/eunit.hrl").

-define(PAYLOAD, <<"dist-marker">>).

log(#{msg := Msg}, #{config := #{pid := Pid}}) ->
    Pid ! {logged, Msg};
log(_Event, _Config) ->
    ok.

delivered_message_is_not_logged_test() ->
    Frame = <<(byte_size(?PAYLOAD)):32, ?PAYLOAD/binary>>,
    Logged = captured(fun() ->
        {ok, <<>>} = quic_dist_controller:deliver_complete_messages(
            undefined, Frame, 10, fun(_DHandle, ?PAYLOAD) -> ok end
        )
    end),
    ?assertNotEqual([], Logged),
    Text = iolist_to_binary(io_lib:format("~p", [Logged])),
    ?assertEqual(nomatch, binary:match(Text, ?PAYLOAD)).

captured(Fun) ->
    Id = list_to_atom("quic_dist_log_" ++ integer_to_list(erlang:unique_integer([positive]))),
    #{level := Primary} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, all),
    ok = logger:add_handler(Id, ?MODULE, #{level => all, config => #{pid => self()}}),
    try
        Fun()
    after
        logger:remove_handler(Id),
        logger:set_primary_config(level, Primary)
    end,
    messages().

messages() ->
    receive
        {logged, Msg} -> [Msg | messages()]
    after 0 -> []
    end.
