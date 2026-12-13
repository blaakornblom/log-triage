"""Merging event streams into one timeline.

YOUR PART: copy your implementations from ex07_timeline.py.
A timeline event is a tuple (time: datetime, source: str, text: str).
"""
import heapq
import bisect

def merge_timelines(*streams) -> list:
    """Merge streams that are each already sorted by time, in O(N log k).

    Ties: earlier stream argument first; within a stream keep the original order.
    Hint: heapq.merge with a key of (time, stream_index, position).
    """
    return list(heapq.merge(*streams, key = lambda v: v[0]))


def events_between(timeline, start, end) -> list:
    """Events with start <= time <= end, order preserved. Use bisect."""
    times = [time for (time, source, text) in timeline]
    return timeline[bisect.bisect_left(times, start):bisect.bisect_right(times,end)]
