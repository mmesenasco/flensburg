"""Flensburg - Console: a live, filterable view of one or more antennas on a world map.

The console is a consumer of the antenna feed. It opens ``/v1/stream`` on each antenna (the
antenna never connects to the console), adds geolocation and IoC matches to every record, and
serves a single-page view with a map, a port waterfall and granular filters.
"""
