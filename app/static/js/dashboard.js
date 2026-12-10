/**
 * SecureAuthX - Admin Security Analytics Dashboard Charts
 */

function initSecurityCharts(stats) {
    const ctx = document.getElementById('loginStatusChart');
    if (!ctx) return;

    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Successful Logins', 'Failed Attempts', 'Locked Accounts'],
            datasets: [{
                data: [stats.success || 0, stats.failed || 0, stats.locked || 0],
                backgroundColor: [
                    '#10B981', // Emerald
                    '#EF4444', // Rose
                    '#F59E0B'  // Amber
                ],
                borderColor: '#0E1424',
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94A3B8',
                        font: {
                            family: 'Inter',
                            size: 12
                        }
                    }
                }
            },
            cutout: '70%'
        }
    });
}
