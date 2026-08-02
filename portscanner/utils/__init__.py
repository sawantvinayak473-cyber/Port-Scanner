"""portscanner.utils — input validation, DNS resolution, privilege checks."""

from portscanner.utils.validation import (
    is_valid_ip,
    is_valid_domain,
    resolve_target,
    describe_target,
    reverse_dns_lookup,
    validate_port,
    validate_port_range,
    validate_timeout,
    validate_thread_count,
    check_raw_socket_privileges,
    auto_thread_count,
)
