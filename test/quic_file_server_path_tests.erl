%%% -*- erlang -*-
%%%
%%% The bundled file servers take the path from the request. It must
%%% name a file under the directory they serve, however it is written.

-module(quic_file_server_path_tests).

-include_lib("eunit/include/eunit.hrl").

file_server_path_test_() ->
    {setup, fun setup/0, fun cleanup/1, fun(Dirs) ->
        [
            {"h3 server serves a file in the root", fun() -> h3_serves(Dirs) end},
            {"h3 server refuses a path that climbs out", fun() -> h3_refuses_dotdot(Dirs) end},
            {"h3 server refuses a symlink out of the root", fun() -> h3_refuses_link(Dirs) end},
            {"interop server serves a file in the root", fun() -> interop_serves(Dirs) end},
            {"interop server refuses a path that climbs out", fun() ->
                interop_refuses_dotdot(Dirs)
            end},
            {"interop server refuses an absolute path", fun() -> interop_refuses_absolute(Dirs) end},
            {"interop server refuses a symlink out of the root", fun() ->
                interop_refuses_link(Dirs)
            end}
        ]
    end}.

setup() ->
    Base = filename:join(
        "/tmp", "quic_file_server_" ++ integer_to_list(erlang:unique_integer([positive]))
    ),
    Root = filename:join(Base, "www"),
    ok = filelib:ensure_dir(filename:join(Root, "x")),
    ok = file:write_file(filename:join(Root, "page.html"), <<"page">>),
    Secret = filename:join(Base, "secret.key"),
    ok = file:write_file(Secret, <<"secret">>),
    ok = file:make_symlink(Secret, filename:join(Root, "link")),
    #{base => Base, root => Root, secret => Secret}.

cleanup(#{base := Base}) ->
    file:del_dir_r(Base).

h3_serves(#{root := Root}) ->
    {ok, File} = quic_h3_server:resolve_path(<<"/page.html">>, Root),
    ?assertEqual({ok, <<"page">>}, file:read_file(File)).

h3_refuses_dotdot(#{root := Root}) ->
    ?assertEqual(unsafe, quic_h3_server:resolve_path(<<"/../secret.key">>, Root)),
    ?assertEqual(unsafe, quic_h3_server:resolve_path(<<"/a/../../secret.key">>, Root)).

h3_refuses_link(#{root := Root}) ->
    ?assertEqual(unsafe, quic_h3_server:resolve_path(<<"/link">>, Root)).

interop_serves(#{root := Root}) ->
    ?assertEqual({ok, <<"page">>}, quic_interop_server:read_www_file(Root, "page.html")).

interop_refuses_dotdot(#{root := Root}) ->
    ?assertMatch({error, _}, quic_interop_server:read_www_file(Root, "../secret.key")).

interop_refuses_absolute(#{root := Root, secret := Secret}) ->
    ?assertMatch({error, _}, quic_interop_server:read_www_file(Root, Secret)).

interop_refuses_link(#{root := Root}) ->
    ?assertMatch({error, _}, quic_interop_server:read_www_file(Root, "link")).
