"""Request tracing hooks for DNS and connection timings."""

import time
from types import SimpleNamespace

import aiohttp


def _trace_context(trace_request_ctx=None) -> SimpleNamespace:
    """Give requests made without a timings dict a throwaway one, so the hooks never see None."""
    return SimpleNamespace(trace_request_ctx={} if trace_request_ctx is None else trace_request_ctx)


def create_trace_config() -> aiohttp.TraceConfig:
    """Record dns_ms and conn_ms. aiohttp resolves DNS inside connect, so conn_ms includes dns_ms."""
    trace = aiohttp.TraceConfig(trace_config_ctx_factory=_trace_context)

    def timer(start_signal, end_signal, key):
        async def on_start(session, ctx, params):
            ctx.trace_request_ctx[f"_{key}"] = time.perf_counter()

        async def on_end(session, ctx, params):
            started = ctx.trace_request_ctx.get(f"_{key}")
            if started is not None:
                ctx.trace_request_ctx[key] = (time.perf_counter() - started) * 1000

        start_signal.append(on_start)
        end_signal.append(on_end)

    timer(trace.on_dns_resolvehost_start, trace.on_dns_resolvehost_end, "dns_ms")
    timer(trace.on_connection_create_start, trace.on_connection_create_end, "conn_ms")
    return trace
