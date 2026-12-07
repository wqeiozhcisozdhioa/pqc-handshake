"""Offline classic-pcap IPv4 reassembly and complete encoded IKE accounting."""
import ipaddress
from pathlib import Path
import struct

def datagrams(path):
    data=Path(path).read_bytes()
    if len(data)<24:raise ValueError('Truncated pcap header')
    magic=data[:4]
    endian={b'\xd4\xc3\xb2\xa1':'<',b'\xa1\xb2\xc3\xd4':'>',b'\x4d\x3c\xb2\xa1':'<',b'\xa1\xb2\x3c\x4d':'>'}.get(magic)
    if endian is None:raise ValueError('Unsupported pcap format')
    link=struct.unpack(endian+'I',data[20:24])[0]
    if link!=1:raise ValueError('Expected Ethernet capture')
    pos=24;frame=0;pending={};result=[]
    while pos<len(data):
        if pos+16>len(data):raise ValueError('Truncated packet header')
        sec,sub,inc,orig=struct.unpack(endian+'IIII',data[pos:pos+16]);pos+=16;frame+=1
        raw=data[pos:pos+inc];pos+=inc
        if inc!=orig or len(raw)!=inc:raise ValueError('Truncated packet')
        if len(raw)<14:raise ValueError('Short Ethernet frame')
        eth=struct.unpack('!H',raw[12:14])[0];start=14
        while eth in (0x8100,0x88a8):
            if start+4>len(raw):raise ValueError('Short VLAN frame')
            eth=struct.unpack('!H',raw[start+2:start+4])[0];start+=4
        if eth!=0x0800:continue
        ip=raw[start:]
        if len(ip)<20:raise ValueError('Short IPv4 header')
        ihl=(ip[0]&15)*4;length=int.from_bytes(ip[2:4],'big')
        if ip[0]>>4!=4 or ihl<20 or length<ihl or length>len(ip):raise ValueError('Invalid IPv4 length')
        if ip[9]!=17:continue
        src=str(ipaddress.ip_address(ip[12:16]));dst=str(ipaddress.ip_address(ip[16:20]))
        ipid=int.from_bytes(ip[4:6],'big');bits=int.from_bytes(ip[6:8],'big');offset=(bits&8191)*8;more=bool(bits&8192)
        payload=ip[ihl:length];key=(src,dst,ipid)
        group=pending.setdefault(key,dict(parts={},frames=[],total=None,first_frame=frame))
        if offset in group['parts']:raise ValueError('Duplicate fragment offset before reassembly')
        group['parts'][offset]=payload;group['frames'].append(frame)
        if not more:group['total']=offset+len(payload)
        total=group['total'];cursor=0
        for off,part in sorted(group['parts'].items()):
            if off!=cursor:break
            cursor+=len(part)
        if total is not None and cursor==total:
            udp=b''.join(v for _,v in sorted(group['parts'].items()));del pending[key]
            if len(udp)<8:raise ValueError('Short UDP datagram')
            sport,dport,size=struct.unpack('!HHH',udp[:6])
            if size!=len(udp):raise ValueError('UDP reassembled length mismatch')
            body=udp[8:]
            if sport not in (500,4500) and dport not in (500,4500):continue
            if sport==4500 or dport==4500:
                if body[:4]!=bytes(4):continue
                body=body[4:]
            if len(body)<28:continue
            if body[17]>>4!=2:continue
            declared=int.from_bytes(body[24:28],'big')
            if declared!=len(body):raise ValueError('IKE encoded length mismatch')
            item=dict(src=src,dst=dst,spi_i=body[:8].hex(),spi_r=body[8:16].hex(),next_payload=body[16],exchange=body[18],flags=body[19],message_id=int.from_bytes(body[20:24],'big'),ike_bytes=len(body),ip_fragments=len(group['frames']),first_frame=group['first_frame'],notifications=[])
            if body[18]==34:
                kind=body[16];off=28
                while kind:
                    if off+4>len(body):raise ValueError('Short cleartext payload')
                    following=body[off];n=int.from_bytes(body[off+2:off+4],'big')
                    if n<4 or off+n>len(body):raise ValueError('Invalid cleartext payload size')
                    if kind==41:
                        if n<8:raise ValueError('Short Notify')
                        item['notifications'].append(int.from_bytes(body[off+6:off+8],'big'))
                    kind=following;off+=n
                if off!=len(body):raise ValueError('Trailing bytes after INIT payloads')
            if body[16]==53:
                if len(body)<36:raise ValueError('Short SKF')
                if int.from_bytes(body[30:32],'big')!=len(body)-28:raise ValueError('SKF payload length mismatch')
                item['fragment_number']=int.from_bytes(body[32:34],'big');item['fragment_total']=int.from_bytes(body[34:36],'big')
                if not 1<=item['fragment_number']<=item['fragment_total']:raise ValueError('Invalid SKF numbering')
            result.append(item)
    if pending:raise ValueError('Incomplete IPv4 fragment groups')
    return result

def summarize(path, require_pair=True, require_notify=True):
    packets=datagrams(path)
    init=[p for p in packets if p['exchange']==34 and p['message_id']==0]
    requests=[p for p in init if p['src']=='192.0.2.129' and not p['flags']&32]
    pairs={p['spi_i'] for p in requests}
    if len(pairs)>1:raise ValueError('Multiple INIT initiator SPI values in one case')
    request=requests[0] if requests else None
    responses=[p for p in init if p['src']=='192.0.2.130' and p['flags']&32 and (request is None or p['spi_i']==request['spi_i'])]
    response=responses[0] if responses else None
    if require_pair and (request is None or response is None):raise ValueError('Missing INIT request/response')
    if require_notify:
        for row in (request,response):
            if row is not None and 16430 not in row['notifications']:raise ValueError('FRAGMENTATION_SUPPORTED absent')
    skf=[p for p in packets if p['next_payload']==53]
    return dict(request=request,response=response,skf=skf,ike_datagrams=len(packets),init_datagrams=len(init))


def validate_auth_skf(wires,hosts):
    """Bind complete bilateral AUTH fragment sets to this case's INIT SPI pair."""
    reference=wires[hosts[0]]
    spi_i=reference['request']['spi_i'];spi_r=reference['response']['spi_r']
    inventories=[]
    for capture_host in hosts:
        groups={}
        for p in wires[capture_host]['skf']:
            if p['exchange']!=35:continue
            if p['spi_i']!=spi_i or p['spi_r']!=spi_r:raise ValueError('Unrelated AUTH SPI pair')
            if p['src'] not in hosts:raise ValueError('Unexpected AUTH endpoint')
            expected_flags=8 if p['src']==hosts[0] else 32
            peer=hosts[1] if p['src']==hosts[0] else hosts[0]
            if p['flags']!=expected_flags or p['dst']!=peer:raise ValueError('AUTH direction flags differ')
            key=(p['src'],p['message_id'])
            groups.setdefault(key,[]).append(p)
        inventory={}
        for src in hosts:
            keys=[k for k in groups if k[0]==src]
            if len(keys)!=1:raise ValueError('Missing or ambiguous AUTH message')
            key=keys[0];parts=groups[key];totals={p['fragment_total'] for p in parts}
            if len(totals)!=1:raise ValueError('Inconsistent AUTH fragment totals')
            total=next(iter(totals))
            if {p['fragment_number'] for p in parts}!=set(range(1,total+1)):raise ValueError('Incomplete AUTH fragment set')
            # Retransmissions may repeat a fragment, but cannot change its size.
            for number in range(1,total+1):
                sizes={p['ike_bytes'] for p in parts if p['fragment_number']==number}
                if len(sizes)!=1:raise ValueError('Conflicting AUTH fragment retransmission')
            inventory[key]=sorted((n,next(p['ike_bytes'] for p in parts if p['fragment_number']==n)) for n in range(1,total+1))
        if len({k[1] for k in inventory})!=1:raise ValueError('AUTH request/response message ID differs')
        inventories.append(inventory)
    if inventories[0]!=inventories[1]:raise ValueError('Bilateral AUTH fragment sets differ')
    return True
