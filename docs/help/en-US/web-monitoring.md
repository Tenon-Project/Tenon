---
id: web-monitoring
title: Web monitoring
summary: How to add monitoring targets, view monitoring status, and handle alerts.
tags: [web, monitoring, alerts]
---

# Web monitoring

The web monitoring module helps you check the availability of target websites and detect service interruptions early.

## Viewing the monitoring overview

1. Click "Web Monitoring" in the left navigation
2. The top of the page shows summary cards:
   - Total sites
   - Normal sites (green)
   - Down sites (red)
   - Pending sites
   - Open incidents (red)

## Adding a monitoring site

1. Click the "Add Site" button
2. Fill in site information:
   - **Name**: Site identifier
   - **Domain**: Monitoring target address
   - **Description**: Purpose of the site
   - **Tags**: Category tags
   - **Active**: Whether to start monitoring immediately
3. Add monitoring endpoints:
   - **Endpoint name**: e.g., "Homepage", "API endpoint"
   - **Path**: URL path
   - **Monitor type**: HTTP/HTTPS
   - **Heartbeat interval**: Check frequency (seconds)
   - **Timeout**: Request timeout (seconds)
   - **Max retries**: Consecutive failures before marking as down
   - **Expected status code**: Normal response status code
   - **Keyword check** (optional): Check if the page contains/excludes a specific keyword
   - **Enable notification**: Whether to send alerts on failure
4. Click "Confirm"

## Viewing monitoring status

- The site list shows the current status of each monitoring target
- Click the "Down" filter button to show only sites currently having issues
- Type a site name in the search box to find it quickly

## Viewing incidents

1. The "Latest Incidents" section at the bottom shows recent failure events
2. Filter by site using the dropdown
3. Each incident shows the site name, endpoint, and time of occurrence

## Managing monitoring sites

- **Edit**: Click a site's "Update" button to modify its configuration
- **View details**: Click "View Details" to see complete monitoring information
- **Enable/Disable**: Toggle the monitoring switch for a site
