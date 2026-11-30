"""gunicorn settings (loaded automatically from the working directory)."""


def post_fork(server, worker):
    # Every worker starts the alert monitor thread; a file lock makes sure
    # only one of them actually checks and notifies.
    from blueprints.manager import ReverseProxyManager
    import monitoring
    monitoring.start_monitor(ReverseProxyManager)
