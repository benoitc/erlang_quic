%%% -*- erlang -*-
%%%
%%% CRYPTO frame reassembly: the cost of a frame does not depend on how
%%% many chunks are buffered, the byte cap counts what is held, and a
%%% ClientHello split across reordered frames is read as a whole.

-module(quic_crypto_reassembly_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(CAP, 262144).

duplicate_frame_cost_independent_of_buffered_chunks_test() ->
    Full = lists:foldl(fun(Off, S) -> crypto(Off, <<>>, S) end, server(), lists:seq(1, 2047)),
    ?assertEqual(undefined, Full#state.close_reason),
    Empty = crypto(1, <<>>, server()),
    Base = reductions(fun() -> duplicates(380, Empty) end),
    Cost = reductions(fun() -> duplicates(380, Full) end),
    ?assert(Cost < 10 * Base, {Cost, Base}).

buffered_count_matches_buffer_test() ->
    Frames = [
        {40, <<0:80>>},
        {20, <<0:40>>},
        {20, <<0:160>>},
        {4, <<0:64>>},
        {0, <<1, 1000:24>>},
        {8, <<0:96>>}
    ],
    States = lists:foldl(
        fun({Off, D}, [S | _] = Acc) -> [crypto(Off, D, S) | Acc] end, [server()], Frames
    ),
    [?assertEqual(held(S), buffered(S)) || S <- States],
    [Last | _] = States,
    ?assertEqual(undefined, Last#state.close_reason),
    ?assertEqual(0, buffered(Last)).

byte_cap_test() ->
    S1 = lists:foldl(
        fun(Off, S) -> crypto(Off, <<0:(65536 * 8)>>, S) end,
        server(),
        [2, 65538, 131074, 196610]
    ),
    ?assertEqual(undefined, S1#state.close_reason),
    ?assertEqual(?CAP, buffered(S1)),
    S = crypto(1, <<0>>, S1),
    ?assertMatch({transport, ?QUIC_CRYPTO_BUFFER_EXCEEDED, _}, S#state.close_reason).

%% At most 2048 out-of-order CRYPTO chunks are held (MAX_CRYPTO_BUFFER_ENTRIES).
entry_cap_test() ->
    Full = lists:foldl(
        fun(Off, S) -> crypto(Off, <<0>>, S) end, server(), lists:seq(2, 2 * 2048, 2)
    ),
    ?assertEqual(undefined, Full#state.close_reason),
    ?assertEqual(2048, buffered(Full)),
    S = crypto(2 * 2049, <<0>>, Full),
    ?assertMatch({transport, ?QUIC_CRYPTO_BUFFER_EXCEEDED, _}, S#state.close_reason).

byte_cap_after_drain_test() ->
    S1 = crypto(0, <<1, 16#03ffff:24>>, server()),
    S2 = crypto(100, <<0:(131072 * 8)>>, S1),
    S3 = crypto(4, <<0:(96 * 8)>>, S2),
    ?assertEqual(0, buffered(S3)),
    S = lists:foldl(
        fun(Off, Acc) -> crypto(Off, <<0:(65536 * 8)>>, Acc) end,
        S3,
        [131173, 196709]
    ),
    ?assertEqual(undefined, S#state.close_reason),
    ?assertEqual(131072, buffered(S)).

client_hello_split_out_of_order_test() ->
    CH = client_hello(),
    Whole = crypto(0, CH, server()),
    ?assertEqual(undefined, Whole#state.close_reason),
    ?assertEqual(awaiting_client_finished, (Whole#state.hs)#hs.tls_state),
    Chunks = [
        {Off, binary:part(CH, Off, min(16, byte_size(CH) - Off))}
     || Off <- lists:seq(0, byte_size(CH) - 1, 16)
    ],
    [First | Rest] = Chunks,
    Overlap = {8, binary:part(CH, 8, 40)},
    Frames = lists:reverse(Rest) ++ [lists:nth(3, Rest), Overlap, First],
    Split = lists:foldl(fun({Off, D}, S) -> crypto(Off, D, S) end, server(), Frames),
    ?assertEqual(undefined, Split#state.close_reason),
    ?assertEqual((Whole#state.hs)#hs.tls_state, (Split#state.hs)#hs.tls_state),
    ?assertEqual((Whole#state.hs)#hs.crypto_offset, (Split#state.hs)#hs.crypto_offset),
    ?assertEqual(held(Split), buffered(Split)).

duplicates(0, S) ->
    S;
duplicates(N, S) ->
    duplicates(N - 1, crypto(1, <<>>, S)).

reductions(F) ->
    {reductions, R0} = erlang:process_info(self(), reductions),
    F(),
    {reductions, R1} = erlang:process_info(self(), reductions),
    R1 - R0.

crypto(Off, Data, S) ->
    quic_connection:process_frame(initial, {crypto, Off, Data}, S).

buffered(#state{hs = #hs{crypto_buffered = B}}) ->
    maps:get(initial, B).

held(#state{hs = #hs{crypto_buffer = B}}) ->
    lists:sum([byte_size(D) || D <- gb_trees:values(maps:get(initial, B))]).

server() ->
    S0 = quic_connection_test_support:with_keys_and_socket(
        quic_connection_test_support:state_for_role(server)
    ),
    #state{hs = HS, cfg = Cfg} = S0,
    #{cert := Cert, key := Key} = public_key:pkix_test_root_cert(
        "localhost", [{key, {namedCurve, secp256r1}}]
    ),
    S0#state{
        max_data_local = 1000000,
        last_activity = erlang:monotonic_time(millisecond),
        cfg = Cfg#conn_cfg{
            cipher_preference = [aes_128_gcm],
            tls_groups = [x25519],
            alpn_list = [<<"h3">>],
            idle_timeout = 30000,
            verify = false,
            scid = <<2:64>>,
            original_dcid = <<1:64>>,
            max_stream_data_bidi_local = 1000,
            max_stream_data_bidi_remote = 1000,
            max_stream_data_uni = 1000
        },
        hs = HS#hs{
            tls_state = awaiting_client_hello,
            tls_transcript = <<>>,
            server_cert = Cert,
            server_private_key = Key
        }
    }.

client_hello() ->
    {CH, _, _} = quic_tls:build_client_hello(#{
        server_name => <<"localhost">>,
        alpn => [<<"h3">>],
        transport_params => #{initial_scid => <<"peer-cid">>},
        groups => [x25519],
        ciphers => [aes_128_gcm],
        key_pair => quic_crypto:generate_key_pair(x25519)
    }),
    CH.
