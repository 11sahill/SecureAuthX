/* SecureAuthX v5.0 — Pure Black + Deep Crimson Chart Telemetry */

function hideChartSkeleton(canvas) {
    const parent = canvas ? canvas.closest('.chart-shell') : null;
    if (!parent) return;
    const skeleton = parent.querySelector('.skeleton-overlay');
    if (skeleton) skeleton.classList.add('hidden');
}

function initSecurityCharts(stats) {
    const canvas = document.getElementById('loginStatusChart');
    if (!canvas) return;
    if (typeof Chart === 'undefined') {
        hideChartSkeleton(canvas);
        return;
    }

    const ctx = canvas.getContext('2d');
    const dataValues = [
        Number(stats && stats.success) || 0,
        Number(stats && stats.failed) || 0,
        Number(stats && stats.locked) || 0,
    ];
    const hasData = dataValues.some((v) => v > 0);

    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Successful Logins', 'Failed Attempts', 'Account Lockouts'],
            datasets: [{
                data: hasData ? dataValues : [1, 0, 0],
                backgroundColor: hasData
                    ? ['rgba(34, 197, 94, 0.85)', 'rgba(255, 23, 68, 0.88)', 'rgba(250, 204, 21, 0.85)']
                    : ['rgba(255, 255, 255, 0.08)', 'rgba(255, 255, 255, 0.04)', 'rgba(255, 255, 255, 0.04)'],
                borderColor: ['#22C55E', '#FF1744', '#FACC15'],
                borderWidth: hasData ? 1.5 : 0,
                hoverOffset: 6,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '74%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#A1A1AA',
                        padding: 16,
                        usePointStyle: true,
                        pointStyle: 'circle',
                        font: { family: 'Inter, sans-serif', size: 12, weight: 500 },
                    },
                },
                tooltip: {
                    enabled: hasData,
                    backgroundColor: '#0A0A0A',
                    titleColor: '#FFFFFF',
                    bodyColor: '#A1A1AA',
                    borderColor: 'rgba(255, 255, 255, 0.16)',
                    borderWidth: 1,
                    padding: 12,
                    cornerRadius: 12,
                },
            },
        },
    });

    hideChartSkeleton(canvas);
}

function initUserLoginChart(stats) {
    const canvas = document.getElementById('userSecurityChart');
    if (!canvas) return;
    if (typeof Chart === 'undefined') {
        hideChartSkeleton(canvas);
        return;
    }

    const ctx = canvas.getContext('2d');
    const successCount = Number(stats && stats.success) || 0;
    const failedCount = Number(stats && stats.failed) || 0;
    const lockedCount = Number(stats && stats.locked) || 0;

    new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['Verified Sign-Ins', 'Failed Attempts', 'Lockout Events'],
            datasets: [{
                label: 'Events',
                data: [successCount, failedCount, lockedCount],
                backgroundColor: [
                    'rgba(34, 197, 94, 0.72)',
                    'rgba(255, 23, 68, 0.82)',
                    'rgba(250, 204, 21, 0.75)',
                ],
                borderColor: ['#22C55E', '#FF1744', '#FACC15'],
                borderWidth: 1,
                borderRadius: 10,
                barThickness: 32,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: '#0A0A0A',
                    titleColor: '#FFFFFF',
                    bodyColor: '#A1A1AA',
                    borderColor: 'rgba(255, 255, 255, 0.16)',
                    borderWidth: 1,
                    padding: 10,
                    cornerRadius: 10,
                },
            },
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { color: '#A1A1AA', font: { family: 'Inter, sans-serif', size: 12 } },
                },
                y: {
                    beginAtZero: true,
                    ticks: {
                        stepSize: 1,
                        precision: 0,
                        color: '#A1A1AA',
                        font: { family: 'Inter, sans-serif', size: 11 },
                    },
                    grid: { color: 'rgba(255, 255, 255, 0.06)' },
                },
            },
        },
    });

    hideChartSkeleton(canvas);
}
