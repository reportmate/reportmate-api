WITH current_devices AS (
    SELECT
        device.serial_number,
        COALESCE(
            NULLIF(trim(inventory.data->>'location'), ''),
            NULLIF(trim(inventory.data->>'room'), '')
        ) AS room,
        NULLIF(trim(inventory.data->>'department'), '') AS area,
        CASE
            WHEN lower(device.platform) LIKE '%%windows%%' THEN 'windows'
            WHEN lower(device.platform) IN ('darwin', 'macos', 'os x') THEN 'macos'
            ELSE 'other'
        END AS platform
    FROM devices AS device
    LEFT JOIN inventory ON inventory.device_id = device.id
    WHERE device.archived = FALSE
      AND device.serial_number IS NOT NULL
      AND device.serial_number NOT LIKE 'TEST-%%'
      AND device.serial_number <> 'localhost'
), observed AS (
    SELECT
        usage.device_id, usage.app_name, usage.launches, usage.active_seconds,
        device.room, device.area, device.platform
    FROM usage_history AS usage
    JOIN current_devices AS device ON device.serial_number = usage.device_id
    WHERE usage.date = %s
), reporting_devices AS (
    SELECT DISTINCT device_id FROM observed
), coverage AS (
    SELECT
        device.room, device.area, device.platform,
        count(*) AS eligible_devices,
        count(reporting.device_id) AS reporting_devices
    FROM current_devices AS device
    LEFT JOIN reporting_devices AS reporting ON reporting.device_id = device.serial_number
    GROUP BY device.room, device.area, device.platform
)
SELECT
    room, area, platform, NULL::text AS application,
    NULL::double precision AS active_seconds, NULL::bigint AS launches,
    NULL::bigint AS active_devices, eligible_devices, reporting_devices
FROM coverage
UNION ALL
SELECT
    room, area, platform, app_name,
    sum(active_seconds), sum(launches),
    count(DISTINCT device_id) FILTER (WHERE active_seconds > 0), NULL, NULL
FROM observed
GROUP BY room, area, platform, app_name
ORDER BY room, area, platform, application
LIMIT %s
