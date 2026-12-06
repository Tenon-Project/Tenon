async def system_operation_status(consumer, event):
    payload = event.get("payload") if isinstance(event, dict) else {}
    await consumer.send_action("node:system_operation_status", payload if isinstance(payload, dict) else {})
