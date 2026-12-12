%%% -*- erlang -*-
%%%
%%% QUIC Listener Pool Supervisor
%%% RFC 9000 Section 5 - Connections
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @private

-module(quic_listener_sup_sup).
-behaviour(supervisor).

-export([
    start_link/3,
    init/1,
    start_listener/2
]).

-spec start_link(inet:port_number(), map() | fun(() -> map()), pid()) ->
    supervisor:startlink_ret().
start_link(Port, Opts, Parent) ->
    supervisor:start_link(?MODULE, {Port, quic_redact:seal(Opts), Parent}).

%%====================================================================
%% supervisor callbacks
%%====================================================================

init({Port, Sealed, Parent}) ->
    Opts = quic_redact:open(Sealed),
    PoolSize = max(1, maps:get(pool_size, Opts, 1)),
    Intensity = max(1, ceil(math:log2(PoolSize))),
    SupFlags = #{strategy => one_for_one, intensity => Intensity, period => 5},

    %% Generate shared reset secret for consistent stateless resets
    ResetSecret = maps:get(reset_secret, Opts, crypto:strong_rand_bytes(32)),

    %% Configure pool options
    PoolOpts = Opts#{
        supervisor => Parent,
        reset_secret => ResetSecret,
        reuseport => PoolSize > 1
    },

    %% Create child specs for each listener in the pool
    Children = [
        #{
            id => {quic_listener, N},
            start => {?MODULE, start_listener, [Port, quic_redact:seal(PoolOpts)]},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [quic_listener]
        }
     || N <- lists:seq(1, PoolSize)
    ],

    {ok, {SupFlags, Children}}.

%% @private
%% Start one listener of the pool. A supervisor runs this in its own
%% process. On port 0 the first listener takes an ephemeral port and the
%% supervisor keeps it, so the other listeners join that port through
%% SO_REUSEPORT and a restarted listener binds it again.
-spec start_listener(inet:port_number(), fun(() -> map())) -> {ok, pid()} | {error, term()}.
start_listener(0, Sealed) ->
    case get({?MODULE, port}) of
        undefined ->
            Opts = (quic_redact:open(Sealed))#{report_port_to => self()},
            case quic_listener:start_link(0, quic_redact:seal(Opts)) of
                {ok, Pid} = Started ->
                    %% Sent before the listener's start returned, so it is here.
                    receive
                        {quic_listener, bound_port, Pid, Port} ->
                            put({?MODULE, port}, Port)
                    after 0 ->
                        ok
                    end,
                    Started;
                Other ->
                    Other
            end;
        Port ->
            quic_listener:start_link(Port, Sealed)
    end;
start_listener(Port, Sealed) ->
    quic_listener:start_link(Port, Sealed).
