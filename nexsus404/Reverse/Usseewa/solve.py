#!/usr/bin/env python3
"""Solver Usseewa (HOLOGY 9 Quals - Reverse).

Alur pengecekan di main.gd (hasil dekompilasi token .gdc):

    prev = 66 ; seen = 0
    while seen < n:                      # n = 60
        key  = (px ^ py ^ deg ^ shard) & 255
        slot = ticket ^ shard ^ 90
        got  = mix(raw[slot], key, seen, prev) & 255
        bad |= got ^ target
        prev = got ; seen += 1

mix() dari libmemory_mixer (arg: v, k, A=seen, B=prev):
    x = rol8((v ^ k) & 255, (A % 7) + 1)
    d = (A*16 + B + A + 45 + x) & 255
    a = (29*A + 13*k + 113) & 255
    hasil = (a ^ d) & 255

Karena a tidak bergantung pada v, mix bisa dibalik secara langsung.
"""
import json, math

def rol8(x, r):
    r &= 7; x &= 0xff
    return ((x << r) | (x >> (8 - r))) & 0xff if r else x

def ror8(x, r):
    r &= 7; x &= 0xff
    return ((x >> r) | (x << (8 - r))) & 0xff if r else x

def mix(v, k, A, B):
    x = rol8((v ^ k) & 0xff, (A % 7) + 1)
    d = (A * 16 + B + A + 45 + x) & 0xff
    a = (29 * A + 13 * k + 113) & 0xff
    return (a ^ d) & 0xff

def unmix(target, k, A, B):
    """Balikkan mix() untuk mendapatkan v."""
    a = (29 * A + 13 * k + 113) & 0xff
    d = target ^ a
    x = (d - (A * 16 + B + A + 45)) & 0xff
    return ror8(x, (A % 7) + 1) ^ (k & 0xff)

def gd_round(x):
    """round() GDScript: setengah dibulatkan menjauhi nol."""
    return math.floor(x + 0.5) if x >= 0 else math.ceil(x - 0.5)

chain = json.load(open('chain.json'))
n = len(chain)
flag = [None] * n
prev = 66
for seen, node in enumerate(chain):
    px, py, deg, shard = node['px'], node['py'], node['deg'], node['shard']
    key = (px ^ py ^ deg ^ shard) & 255
    slot = node['ticket'] ^ shard ^ 90
    assert 0 <= slot < n, f"slot {slot} di luar jangkauan"
    v = unmix(node['target'], key, seen, prev)
    assert mix(v, key, seen, prev) == node['target'], "verifikasi mix gagal"
    flag[slot] = v
    prev = node['target']

assert all(c is not None for c in flag), "ada slot yang tidak terisi"
print("FLAG:", bytes(flag).decode())
