import os
import time

from flensburg.archive import Archive
from flensburg.records import Record


def line(seq: int, pad: int = 0) -> str:
    rec = Record(kind="syn", src_ip="198.51.100.7", proto="tcp", sensor="t", seq=seq,
                 dst_port=22, detail={"pad": "x" * pad})
    return rec.to_json()


def fill(archive: Archive, first: int, last: int, pad: int = 0) -> None:
    for seq in range(first, last + 1):
        archive.write(line(seq, pad))
    archive.flush()


def seqs(result) -> list[int]:
    from flensburg.archive import seq_of
    return [seq_of(x) for x in result.lines]


def test_empty_archive(tmp_path):
    archive = Archive(tmp_path, 7, 2**30)
    assert archive.next_seq == 1 and archive.first_seq is None
    result = archive.read(0, 10)
    assert result.lines == [] and not result.gap


def test_write_and_read_with_cursor(tmp_path):
    archive = Archive(tmp_path, 7, 2**30)
    fill(archive, 1, 50)
    assert seqs(archive.read(0, 10)) == list(range(1, 11))
    assert seqs(archive.read(45, 100)) == [46, 47, 48, 49, 50]
    assert archive.read(50, 10).lines == []


def test_segments_rotate_and_reads_cross_them(tmp_path):
    archive = Archive(tmp_path, 7, 64 * 1024**2, segment_max_bytes=1024**2)
    fill(archive, 1, 3000, pad=800)  # about 2.7 MB: at least three segments
    assert len(archive.segments) >= 3
    boundary = archive.segments[1].first_seq
    assert seqs(archive.read(boundary - 3, 6)) == list(range(boundary - 2, boundary + 4))


def test_resume_after_restart_and_partial_line(tmp_path):
    archive = Archive(tmp_path, 7, 2**30)
    fill(archive, 1, 20)
    archive.close()
    segment = next(tmp_path.glob("seg-*.jsonl"))
    with segment.open("ab") as fh:
        fh.write(b'{"schema":"flensburg/1","seq":21,"ts":"trunc')  # crash in the middle of a line
    reopened = Archive(tmp_path, 7, 2**30)
    assert reopened.last_seq == 20 and reopened.next_seq == 21
    reopened.write(line(21))
    assert seqs(reopened.read(19, 10)) == [20, 21]


def test_size_limit_drops_oldest_and_counts(tmp_path):
    archive = Archive(tmp_path, 7, 4 * 1024**2, segment_max_bytes=1024**2)
    fill(archive, 1, 8000, pad=800)  # about 7 MB
    archive.enforce_retention()
    assert archive.total_bytes <= 4 * 1024**2 + 1024**2
    assert archive.dropped_records > 0
    result = archive.read(0, 5)
    assert result.gap and seqs(result)[0] == archive.first_seq


def test_age_limit(tmp_path):
    archive = Archive(tmp_path, 1, 2**30, segment_max_bytes=1024**2)
    fill(archive, 1, 2000, pad=800)
    old = time.time() - 3 * 86400
    for segment in archive.segments[:-1]:
        os.utime(segment.path, (old, old))
    removed = archive.enforce_retention()
    assert removed == len([1 for _ in range(removed)]) and removed >= 1
    assert len(archive.segments) >= 1  # the current segment is never removed


def test_read_limit_is_respected(tmp_path):
    archive = Archive(tmp_path, 7, 2**30)
    fill(archive, 1, 100)
    assert len(archive.read(0, 7).lines) == 7
