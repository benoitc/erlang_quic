%%% -*- erlang -*-
%%%
%%% Bytes of a stream kept until more of it arrives.
%%%
%%% Appending to a binary copies it whenever it has been read or the
%%% garbage collector has trimmed it, so a peer that sends a large frame in
%%% small pieces would have it copied for each. Pieces are kept apart here
%%% and joined pairwise, a later one only with an earlier that is no larger:
%%% N bytes sit in some log2(N) pieces and each is copied as many times.
%%% A piece is copied when it comes in, so that it does not hold on to the
%%% packet it was part of.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0

-module(quic_h3_buffer).

-export([append/2, keep/1, size/1, to_binary/1]).

-export_type([buffer/0]).

%% A binary, or the size and the pieces, newest first.
-type buffer() :: binary() | {pos_integer(), [binary(), ...]}.

-spec append(buffer(), binary()) -> buffer().
append(Buffer, <<>>) ->
    Buffer;
append(<<>>, Data) ->
    binary:copy(Data);
append(Buffer, Data) when is_binary(Buffer) ->
    append({byte_size(Buffer), [Buffer]}, Data);
append({Size, Pieces}, Data) ->
    {Size + byte_size(Data), join(Pieces, binary:copy(Data))}.

join([Piece | Pieces], Data) when byte_size(Piece) =< byte_size(Data) ->
    join(Pieces, <<Piece/binary, Data/binary>>);
join(Pieces, Data) ->
    [Data | Pieces].

%% What is left of a delivery, kept as a buffer: a small rest is copied so
%% that it does not hold on to the delivery.
-spec keep(buffer()) -> buffer().
keep(Rest) when is_binary(Rest) ->
    case binary:referenced_byte_size(Rest) > 2 * byte_size(Rest) of
        true -> binary:copy(Rest);
        false -> Rest
    end;
keep(Buffer) ->
    Buffer.

-spec size(buffer()) -> non_neg_integer().
size({Size, _Pieces}) -> Size;
size(Buffer) -> byte_size(Buffer).

-spec to_binary(buffer()) -> binary().
to_binary({_Size, Pieces}) -> iolist_to_binary(lists:reverse(Pieces));
to_binary(Buffer) -> Buffer.
