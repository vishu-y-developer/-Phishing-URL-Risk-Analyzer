// PhishGuard - Phishing URL Risk Analyzer
// Vanilla JavaScript for all interactions

document.addEventListener('DOMContentLoaded', function() {
    // DOM Elements
    const urlInput = document.getElementById('urlInput');
    const analyzeBtn = document.querySelector('.analyze-btn');
    const analyzeBtnMobile = document.getElementById('analyzeBtnMobile');
    const riskCard = document.getElementById('riskCard');
    const recommendationsCard = document.getElementById('recommendationsCard');
    const historySection = document.getElementById('historySection');
    const scoreCircle = document.getElementById('scoreCircle');
    const scoreValue = document.getElementById('scoreValue');
    const progressBar = document.getElementById('progressBar');
    const riskLevel = document.getElementById('riskLevel');
    const analysisStatus = document.getElementById('analysisStatus');
    const recommendationsList = document.getElementById('recommendationsList');
    const historyList = document.getElementById('historyList');
    const clearHistoryBtn = document.querySelector('.clear-history-btn');

    // Mobile nav elements
    const nav = document.querySelector('nav');
    const navLinks = document.querySelector('.nav-links');
    const mobileNavToggle = document.querySelector('.mobile-nav-toggle');

    // State
    let analysisInProgress = false;

    // Initialize FontAwesome if not already loaded
    if (!window.FontAwesome) {
        const faScript = document.createElement('script');
        faScript.src = 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/js/fontawesome.min.js';
        faScript.async = true;
        document.head.appendChild(faScript);
    }

    // Analyze URL
    function analyzeUrl() {
        const url = urlInput.value.trim();

        if (!url) {
            showError('Please enter a URL to analyze');
            return;
        }

        if (analysisInProgress) return;

        analysisInProgress = true;
        showLoadingState(true);
        hideResults();

        // Send to Flask backend
        fetch('/api/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ url: url })
        })
        .then(response => response.json())
        .then(data => {
            if (data.error) {
                showError(data.error);
                analysisInProgress = false;
                showLoadingState(false);
                return;
            }

            displayResults(data);
            updateHistory(data);
            analysisInProgress = false;
            showLoadingState(false);
        })
        .catch(error => {
            console.error('Error:', error);
            showError('Failed to connect to analysis service');
            analysisInProgress = false;
            showLoadingState(false);
        });
    }

    // Display results on screen
    function displayResults(data) {
        const score = data.risk_score;
        const level = data.risk_level;
        const factors = data.factors || [];

        // Update score
        scoreValue.textContent = score;
        scoreCircle.style.transform = `rotate(${score / 2}deg)`;

        // Update progress bar
        progressBar.style.width = `${score}%`;

        // Set progress bar color based on risk level
        if (score >= 70) {
            progressBar.className = 'progress-bar high';
            riskLevel.innerHTML = '<i class="fas fa-exclamation-triangle danger"></i> High Risk';
            riskLevel.style.color = '#e74c3c';
        } else if (score >= 40) {
            progressBar.className = 'progress-bar medium';
            riskLevel.innerHTML = '<i class="fas fa-warning"></i> Medium Risk';
            riskLevel.style.color = '#f39c12';
        } else {
            progressBar.className = 'progress-bar low';
            riskLevel.innerHTML = '<i class="fas fa-check-circle success"></i> Low Risk';
            riskLevel.style.color = '#27ae60';
        }

        // Show risk card
        riskCard.classList.add('visible');

        // Show recommendations
        showRecommendations(factors);

        // Show analysis status
        analysisStatus.textContent = `Analysis completed ${new Date().toLocaleTimeString()}`;
        analysisStatus.style.color = '#2c3e50';

        // Show history section after first analysis
        historySection.classList.add('visible');
    }

    // Show recommendations based on risk factors
    function showRecommendations(factors) {
        recommendationsList.innerHTML = '';

        if (!factors || factors.length === 0) {
            const noRiskItem = document.createElement('div');
            noRiskItem.className = 'recommendation-item';
            noRiskItem.innerHTML = '<i class="fas fa-check-circle success"></i> No specific risks detected. Continue to practice safe browsing habits.';
            recommendationsList.appendChild(noRiskItem);
        } else {
            factors.forEach(factor => {
                const item = document.createElement('div');
                item.className = 'recommendation-item';

                // Map factors to recommendations
                const recommendationMap = {
                    'Suspicious top-level domain': 'Consider using reputable TLDs for your domains',
                    'URL uses IP address instead of domain name': 'Avoid using IP addresses directly; use trusted domain names',
                    'Contains suspicious keyword': 'Be cautious of URLs containing financial or login-related terms',
                    'URL shortener detected': 'Avoid shortened URLs; use the original destination when possible',
                    'URL does not use HTTPS': 'Always ensure websites use HTTPS for encrypted connections',
                    'URL is unusually long': 'Shorten very long URLs and verify the destination before clicking'
                };

                const rec = recommendationMap[factor] || 'Review this URL carefully before proceeding';
                item.innerHTML = `<i class="fas fa-exclamation-triangle warning"></i> ${rec}`;
                recommendationsList.appendChild(item);
            });
        }

        recommendationsCard.classList.add('visible');
    }

    // Hide results
    function hideResults() {
        riskCard.classList.remove('visible');
        recommendationsCard.classList.remove('visible');
    }

    // Update history
    function updateHistory(data) {
        const historyEntry = document.createElement('div');
        historyEntry.className = 'history-entry';
        const timestamp = data.timestamp || new Date().toLocaleTimeString();
        historyEntry.innerHTML = `
            <span class="entry-url">${data.url || 'Unknown URL'}</span>
            <span class="entry-details">${timestamp}</span>
            <span class="entry-score">${data.risk_score}/100</span>
        `;
        historyList.prepend(historyEntry);

        // Keep history to 50 entries
        const entries = document.querySelectorAll('.history-entry');
        if (entries.length > 50) {
            entries[entries.length - 1].remove();
        }
    }

    // Show error message
    function showError(message) {
        analysisStatus.textContent = message;
        analysisStatus.style.color = '#e74c3c';
    }

    // Show loading state
    function showLoadingState(show) {
        if (show) {
            analyzeBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Analyzing...';
            analyzeBtn.disabled = true;
            urlInput.disabled = true;
        } else {
            analyzeBtn.innerHTML = '<i class="fas fa-play"></i> Analyze';
            analyzeBtn.disabled = false;
            urlInput.disabled = false;
        }
    }

    // Event listeners
    analyzeBtn.addEventListener('click', analyzeUrl);
    analyzeBtnMobile.addEventListener('click', analyzeUrl);

    // Enter key to analyze
    urlInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            analyzeUrl();
        }
    });

    // Clear history
    clearHistoryBtn.addEventListener('click', function() {
        if (confirm('Clear all analysis history?')) {
            historyList.innerHTML = '';
            // Clear in-memory history (would need server endpoint in production)
        }
    });

    // Mobile nav toggle
    if (mobileNavToggle) {
        mobileNavToggle.addEventListener('click', function() {
            navLinks.classList.toggle('active');

            // Toggle hamburger animation
            const spans = mobileNavToggle.querySelectorAll('span');
            if (navLinks.classList.contains('active')) {
                spans[0].style.transform = 'rotate(45deg) translate(5px, 5px)';
                spans[1].style.opacity = '0';
                spans[2].style.transform = 'rotate(-45deg) translate(7px, -6px)';
            } else {
                spans[0].style.transform = 'none';
                spans[1].style.opacity = '1';
                spans[2].style.transform = 'none';
            }
        });
    }

    // Initial state
    showLoadingState(false);
    riskCard.classList.remove('visible');
    recommendationsCard.classList.remove('visible');
});