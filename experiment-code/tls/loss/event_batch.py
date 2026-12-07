"""Coalesce only formal-window transport ACKs, after durable remote journaling.

Timer and samples are unchanged. All lifecycle, warmup, failure and restoration
barriers flush pending records and require a durable local ACK before proceeding.
"""
import json
import os

class DurableEvents:
    def __init__(self, send, acknowledge):
        self.send=send; self.acknowledge=acknowledge
        self.sequence=0; self.pending=[]; self.journal=None
    def open_journal(self,path):
        if self.journal is not None:raise RuntimeError('Journal already opened')
        self.journal=open(path,'x',encoding='utf-8')
    def emit(self,kind,value):
        self.sequence+=1
        event=dict(sequence=self.sequence,kind=kind,value=value)
        if self.journal is not None:
            journal_event=event if 'base64' not in value else dict(event,value={k:v for k,v in value.items() if k!='base64'})
            self.journal.write(json.dumps(journal_event)+'\n');self.journal.flush();os.fsync(self.journal.fileno())
        elif kind=='attempt':raise RuntimeError('Formal window without durable journal')
        self.pending.append(event)
        batchable = ((kind=='attempt' or value.get('slot_event') is True) and value.get('technical') is False and value.get('phase') in ('warmup','formal'))
        if not batchable or len(self.pending)>=10:
            packet=self.pending[0] if len(self.pending)==1 else dict(kind='event_batch',sequence=self.sequence,value=list(self.pending))
            self.send(packet)
            self.acknowledge(self.sequence)
            self.pending.clear()

    def rotate(self,cell_id):
        """At a quiescent cell boundary, archive this closed journal before eviction."""
        from pathlib import Path
        from capture import archive_file
        if self.pending or self.journal is None:raise RuntimeError('Journal rotation requires ACKed cell boundary')
        original=Path(self.journal.name)
        self.journal.flush();os.fsync(self.journal.fileno());self.journal.close();self.journal=None
        closed=original.with_name(cell_id+'.event-journal.jsonl')
        if closed.exists():raise RuntimeError('Journal rotation overwrite refused')
        os.rename(original,closed)
        fd=os.open(str(original.parent),os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
        archive_file(closed,self.emit) # Entire closed file and hash durably ACKed.
        closed.unlink()
        self.open_journal(original)

def unpack(packet,previous):
    if not isinstance(packet,dict):raise RuntimeError('Non-object event')
    events=packet.get('value') if packet.get('kind')=='event_batch' else [packet]
    if not isinstance(events,list) or not 1<=len(events)<=10:raise RuntimeError('Invalid batch bound')
    for offset,event in enumerate(events,1):
        if not isinstance(event,dict) or event.get('sequence')!=previous+offset or event.get('kind')=='event_batch' or 'value' not in event:
            raise RuntimeError('Event sequence or schema invalid')
    if packet.get('sequence')!=events[-1]['sequence']:raise RuntimeError('Batch final sequence mismatch')
    return events
