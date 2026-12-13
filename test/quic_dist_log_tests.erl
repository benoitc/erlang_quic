%%% -*- erlang -*-
%%%
%%% Any peer that reaches the distribution port can start a handshake, so
%%% the per-connection handshake steps log at debug, not info.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_dist_log_tests).

-export([log/2]).

-include_lib("eunit/include/eunit.hrl").

-define(QUIET, [debug]).

accept_logs_nothing_above_debug_test() ->
    Trap = process_flag(trap_exit, true),
    Ctrl = spawn(fun fake_controller/0),
    {Pid, Events} = captured(fun() ->
        Pid = quic_dist:accept_connection(self(), Ctrl, node(), [], 5000),
        receive
            {'EXIT', Pid, _} -> ok
        after 5000 -> ?assert(false)
        end,
        Pid
    end),
    process_flag(trap_exit, Trap),
    Ctrl ! stop,
    ?assert(is_pid(Pid)),
    ?assertEqual([], [E || {logged, Level, _} = E <- Events, not lists:member(Level, ?QUIET)]).

%% Answers the calls the accept path makes; every read finds the
%% connection closed.
fake_controller() ->
    receive
        {'$gen_call', From, {recv, _Len}} ->
            gen_statem:reply(From, {error, closed}),
            fake_controller();
        {'$gen_call', From, _Other} ->
            gen_statem:reply(From, ok),
            fake_controller();
        stop ->
            ok;
        _ ->
            fake_controller()
    end.

log(#{level := Level, msg := Msg}, #{config := #{pid := Pid}}) ->
    Pid ! {logged, Level, Msg},
    ok.

captured(Fun) ->
    Id = list_to_atom("quic_dist_log_" ++ integer_to_list(erlang:unique_integer([positive]))),
    #{level := Primary} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, all),
    ok = logger:add_handler(Id, ?MODULE, #{level => all, config => #{pid => self()}}),
    try
        Result = Fun(),
        {Result, logged()}
    after
        logger:remove_handler(Id),
        logger:set_primary_config(level, Primary)
    end.

logged() ->
    receive
        {logged, _, _} = E -> [E | logged()]
    after 0 -> []
    end.
