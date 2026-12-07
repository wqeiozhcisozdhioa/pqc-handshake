"""Validate negotiated TLS1.3 group from public s_client -msg handshakes."""
import re

HEADER = re.compile(r'^[<>]{3}.*?, Handshake \[length [0-9a-fA-F]+\], (ClientHello|ServerHello)\s*$')
HEX = re.compile(r'^\s*(?:[0-9a-fA-F]{2}\s*)+\s*$')


def messages(raw):
    records=[]; kind=None; data=[]
    for line in raw.splitlines()+['END']:
        header=HEADER.match(line)
        if kind is not None and HEX.fullmatch(line) and line.strip():
            data.extend(bytes.fromhex(line)); continue
        if kind is not None:
            records.append((kind,bytes(data)));kind=None;data=[]
        if header: kind=header.group(1)
    return records


def extensions(raw, client):
    expected=1 if client else 2
    if len(raw)<4 or raw[0]!=expected or int.from_bytes(raw[1:4],'big')!=len(raw)-4:
        raise ValueError('Malformed/truncated Hello handshake')
    body=raw[4:]; offset=34
    def take(size):
        nonlocal offset
        if size<0 or offset+size>len(body): raise ValueError('Truncated Hello field')
        value=body[offset:offset+size];offset+=size;return value
    if len(body)<35: raise ValueError('Short Hello')
    take(take(1)[0])
    if client:
        take(int.from_bytes(take(2),'big'))
        take(take(1)[0])
    else: take(3)
    size=int.from_bytes(take(2),'big')
    if offset+size!=len(body): raise ValueError('Hello extension length mismatch')
    result={}
    while offset<len(body):
        tag=int.from_bytes(take(2),'big');length=int.from_bytes(take(2),'big')
        if tag in result: raise ValueError('Duplicate Hello extension')
        result[tag]=take(length)
    return result


def negotiated_group(raw):
    clients=[];servers=[]
    for kind,data in messages(raw):
        ext=extensions(data,kind=='ClientHello')
        if kind=='ClientHello':
            groups=ext.get(10,b'')
            if len(groups)!=4 or groups[:2]!=b'\x00\x02':
                raise ValueError('Client must offer exactly one approved group')
            clients.append(int.from_bytes(groups[2:4],'big'))
        else:
            if ext.get(43)!=b'\x03\x04': raise ValueError('ServerHello is not TLS1.3')
            share=ext.get(51,b'')
            if len(share)==2: continue  # HelloRetryRequest; require final share below.
            if len(share)<5 or int.from_bytes(share[2:4],'big')!=len(share)-4:
                raise ValueError('Invalid final ServerHello key share')
            servers.append(int.from_bytes(share[:2],'big'))
    if not clients or not servers or len(set(clients))!=1 or len(servers)!=1:
        raise ValueError('Missing/ambiguous Hello group evidence')
    if clients[0]!=servers[0]: raise ValueError('Negotiated group differs from sole offered group')
    return dict(sole_offered_group_id=clients[0],negotiated_group_id=servers[0],
                proof='Final TLS1.3 ServerHello key_share matches sole ClientHello supported_group; requested alias fixed by -groups')
