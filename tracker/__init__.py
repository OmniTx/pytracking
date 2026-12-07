# SPDX-License-Identifier: Apache-2.0
"""pytracking forwarding core.

Only the forwarder (run by cron) talks to providers; the receiver never makes
outbound calls. Provider adapters live in ``tracker.adapters`` so private add-ons
can be loaded through the same entry point without the core importing them.
"""
