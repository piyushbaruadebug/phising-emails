
        document.addEventListener('DOMContentLoaded', function() {
            const analyzeBtn = document.getElementById('analyzeBtn');
            const emailContent = document.getElementById('emailContent');
            const resultContainer = document.getElementById('resultContainer');
            const resultText = document.getElementById('resultText');
            const confidenceMeter = document.getElementById('confidenceMeter');
            const confidenceValue = document.getElementById('confidenceValue');
            const featuresList = document.getElementById('featuresList');
            
            // Sample phishing emails for quick testing
            const sampleCards = document.querySelectorAll('.sample-card');
            
            // Event listeners for sample emails
            sampleCards.forEach(card => {
                card.addEventListener('click', function() {
                    emailContent.value = this.getAttribute('data-email');
                });
            });
            
            // Analyze button click handler
            analyzeBtn.addEventListener('click', function() {
                const content = emailContent.value.trim();
                
                if (!content) {
                    alert('Please enter email content to analyze');
                    return;
                }
                
                // Show loading state
                resultContainer.style.display = 'block';
                resultText.textContent = 'Analyzing...';
                resultText.className = 'phishing-result';
                confidenceMeter.style.width = '0%';
                
                // Simulate analysis delay
                setTimeout(() => {
                    // Determine if phishing based on content analysis
                    const isPhishing = analyzeEmail(content);
                    
                    // Generate random confidence between 70-98%
                    const confidence = Math.floor(Math.random() * 28) + 70;
                    
                    // Update UI with results
                    if (isPhishing) {
                        resultText.textContent = 'PHISHING DETECTED';
                        resultText.className = 'phishing-result';
                    } else {
                        resultText.textContent = 'EMAIL IS SAFE';
                        resultText.className = 'safe-result';
                    }
                    
                    confidenceMeter.style.width = `${confidence}%`;
                    confidenceValue.textContent = `${confidence}%`;
                    
                    // Generate suspicious features list
                    generateFeaturesList(content, isPhishing);
                    
                    // Update statistics
                    updateStats(isPhishing);
                }, 1500);
            });
            
            // Function to analyze email content
            function analyzeEmail(content) {
                const lowerContent = content.toLowerCase();
                
                // Check for common phishing indicators
                const phishingIndicators = [
                    /urgent|immediate|act now|limited time/i,
                    /verify|confirm|update|security|account/i,
                    /click here|click below|open attachment/i,
                    /suspended|blocked|locked/i,
                    /congratulations|winner|prize|free gift/i,
                    /bank|paypal|amazon|apple|google|facebook/i,
                    /password|login|username|credentials/i,
                    /https?:\/\/[^\s]*[^a-z0-9.-_]/i // suspicious domains
                ];
                
                let indicatorCount = 0;
                phishingIndicators.forEach(pattern => {
                    if (pattern.test(lowerContent)) {
                        indicatorCount++;
                    }
                });
                
                // Additional checks
                const hasSuspiciousLinks = /http[s]?:\/\/[^\s]*\.[^\s]{2,3}\//.test(content) && !/(gmail|yahoo|outlook|hotmail)\./.test(content);
                const hasGenericGreeting = /^(dear customer|hello user|valued client)/i.test(lowerContent);
                const hasThreateningLanguage = /(will be closed|will be deleted|will be suspended)/i.test(content);
                
                // Calculate phishing probability
                let phishingScore = indicatorCount * 10;
                if (hasSuspiciousLinks) phishingScore += 20;
                if (hasGenericGreeting) phishingScore += 15;
                if (hasThreateningLanguage) phishingScore += 25;
                
                // Return true if score exceeds threshold
                return phishingScore > 30;
            }
            
            // Generate suspicious features list
            function generateFeaturesList(content, isPhishing) {
                const features = [];
                
                if (/(urgent|act now|limited time|immediately)/i.test(content)) {
                    features.push({
                        text: 'Urgent language detected',
                        severity: 'HIGH'
                    });
                }
                
                if (/(verify|confirm|update|security|account)/i.test(content)) {
                    features.push({
                        text: 'Security-related request',
                        severity: 'MEDIUM'
                    });
                }
                
                if (/(click here|click below|open attachment)/i.test(content)) {
                    features.push({
                        text: 'Suspicious action request',
                        severity: 'HIGH'
                    });
                }
                
                if (/(suspended|blocked|locked)/i.test(content)) {
                    features.push({
                        text: 'Account threat detected',
                        severity: 'HIGH'
                    });
                }
                
                if (/(congratulations|winner|prize|free gift)/i.test(content)) {
                    features.push({
                        text: 'Unexpected prize offer',
                        severity: 'MEDIUM'
                    });
                }
                
                if (/http[s]?:\/\/[^\s]*\.[^\s]{2,3}\//.test(content) && !/(gmail|yahoo|outlook|hotmail)\./.test(content)) {
                    features.push({
                        text: 'Suspicious external link',
                        severity: 'HIGH'
                    });
                }
                
                if (/^(dear customer|hello user|valued client)/i.test(content)) {
                    features.push({
                        text: 'Generic greeting used',
                        severity: 'MEDIUM'
                    });
                }
                
                if (features.length === 0) {
                    features.push({
                        text: 'No suspicious features detected',
                        severity: 'SAFE'
                    });
                }
                
                // Update features list in UI
                featuresList.innerHTML = '';
                features.forEach(feature => {
                    const li = document.createElement('li');
                    li.innerHTML = `${feature.text} ${feature.severity}</span>`;
                    featuresList.appendChild(li);
                });
            }
            
            // Update statistics
            function updateStats(isPhishing) {
                const phishingCount = document.getElementById('phishingCount');
                const safeCount = document.getElementById('safeCount');
                const todayCount = document.getElementById('todayCount');
                
                let phishing = parseInt(phishingCount.textContent.replace(/,/g, ''));
                let safe = parseInt(safeCount.textContent.replace(/,/g, ''));
                let today = parseInt(todayCount.textContent);
                
                if (isPhishing) {
                    phishing++;
                } else {
                    safe++;
                }
                today++;
                
                phishingCount.textContent = phishing.toLocaleString();
                safeCount.textContent = safe.toLocaleString();
                todayCount.textContent = today;
            }
            
            // Initialize with sample stats
            document.getElementById('phishingCount').textContent = '1,248';
            document.getElementById('safeCount').textContent = '12,573';
            document.getElementById('accuracyRate').textContent = '96.7%';
            document.getElementById('todayCount').textContent = '847';
        });