"""Inspect or drain the durable audit queue before a release rollback."""
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.db.models import Min, Max
from django.utils import timezone

from src.apps.audit.models import AuditDelivery
from src.apps.audit.services.delivery import consume_batch


class Command(BaseCommand):
    help = "Show durable audit backlog or drain ready events (never delete unmatched records)."

    def add_arguments(self, parser):
        parser.add_argument("--drain", action="store_true")
        parser.add_argument("--max-batches", type=int, default=500)

    def handle(self, *args, **options):
        if connection.vendor != "postgresql":
            raise CommandError("Durable audit queue requires PostgreSQL")
        if options["max_batches"] < 1:
            raise CommandError("max-batches must be positive")
        materialized = 0
        if options["drain"]:
            for _ in range(options["max_batches"]):
                count = consume_batch()
                materialized += count
                if count == 0:
                    break
        pending = AuditDelivery.objects.count()
        state = AuditDelivery.objects.aggregate(oldest=Min("occurred_at"), max_attempts=Max("attempts"))
        oldest = state["oldest"]
        lag = max(0, (timezone.now() - oldest).total_seconds()) if oldest else 0
        self.stdout.write(f"pending={pending} oldest_seconds={lag:.1f} max_attempts={state['max_attempts'] or 0} materialized={materialized}")
        if options["drain"] and pending:
            raise CommandError("Undelivered audit records remain; do not remove the durable queue.")
