async def system_management_status(consumer, event):
    payload = event.get("payload") if isinstance(event, dict) else {}
    await consumer.send_action("node:system_management_status", payload if isinstance(payload, dict) else {})
