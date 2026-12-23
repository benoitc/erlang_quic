%%% -*- erlang -*-
-module(quic_h3_buffer_tests).

-include_lib("eunit/include/eunit.hrl").

pieces_come_out_in_order_test() ->
    rand:seed(exsss, 1),
    Pieces = [rand:bytes(rand:uniform(40) - 1) || _ <- lists:seq(1, 2000)],
    Buffer = fill(Pieces),
    ?assertEqual(iolist_to_binary(Pieces), quic_h3_buffer:to_binary(Buffer)),
    ?assertEqual(iolist_size(Pieces), quic_h3_buffer:size(Buffer)).

small_pieces_are_joined_test() ->
    {100000, Kept} = fill([<<0>> || _ <- lists:seq(1, 100000)]),
    ?assert(length(Kept) =< 17).

%% What is there already is not copied for each piece that follows.
large_piece_is_left_alone_test() ->
    Large = binary:copy(<<1>>, 100000),
    {_, Kept} = fill([Large | [<<0>> || _ <- lists:seq(1, 1000)]]),
    ?assertEqual(Large, lists:last(Kept)).

pieces_do_not_hold_their_packet_test() ->
    Packet = binary:copy(<<1>>, 1200),
    {_, Kept} = fill([binary:part(Packet, 100, Size) || Size <- [300, 200, 100]]),
    ?assertEqual([100, 200, 300], [binary:referenced_byte_size(Piece) || Piece <- Kept]).

empty_test() ->
    ?assertEqual(<<>>, fill([])),
    ?assertEqual(<<>>, fill([<<>>, <<>>])),
    ?assertEqual(0, quic_h3_buffer:size(<<>>)),
    ?assertEqual(<<"a">>, fill([<<"a">>, <<>>])).

fill(Pieces) ->
    lists:foldl(fun(Piece, B) -> quic_h3_buffer:append(B, Piece) end, <<>>, Pieces).
