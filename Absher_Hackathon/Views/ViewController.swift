import UIKit

class ViewController: UIViewController {
    
    // MARK: - UI Elements
    
    private let scrollView = UIScrollView()
    private let contentView = UIView()
    
    private let messageCard = UIView()
    private let messageTitleLabel = UILabel()
    private let messageTextView = UITextView()
    
    private let analyzeButton = UIButton(type: .system)
    
    private let riskLabel = UILabel()
    private let riskDetailLabel = UILabel()
    
    private let segmentsStackView = UIStackView()
    private var segmentViews: [UIView] = []
    
    private let reasonsCard = UIView()
    private let reasonsTitleLabel = UILabel()
    private let reasonsLabel = UILabel()
    
    private let tipsCard = UIView()
    private let tipsTitleLabel = UILabel()
    private let tipsLabel = UILabel()
    
    private let linkStatusCard = UIView()
    private let linkStatusLabel = UILabel()
    
    // MARK: - Lifecycle
    
    override func viewDidLoad() {
        super.viewDidLoad()
        setupUI()
        layoutUI()
        setupInitialTexts()
        // Add tap gesture to dismiss keyboard
        let tap = UITapGestureRecognizer(target: self, action: #selector(dismissKeyboard))
        tap.cancelsTouchesInView = false  // Keep UI interactions working
        view.addGestureRecognizer(tap)
    }
    
    
    
    

    @objc private func dismissKeyboard() {
        // End editing on main view to hide keyboard
        view.endEditing(true)
    }
    
    
    
    // MARK: - Configuration (UI only)
    
    /// Configure all UI with a given analysis result and message text.
    /// - Parameters:
    ///   - result: Analysis result model (coming from FraudAnalyzer).
    ///   - messageText: Raw message text received by the user.
    func configure(with result: FraudAnalysisResult, messageText: String) {
        // Keep user text as-is so they can see what was analyzed
        messageTextView.text = messageText
        
        // Set risk texts
        riskLabel.text = result.riskText
        riskDetailLabel.text = result.detailText
        
        // Set reasons as bullet list
        reasonsLabel.text = result.reasons.map { "• \($0)" }.joined(separator: "\n")
        
        // Set tips as bullet list
        tipsLabel.text = result.tips.map { "• \($0)" }.joined(separator: "\n")
        
        // Set link status
        linkStatusLabel.text = result.linkStatusText
        
        // Update visual segments according to score
        updateSegments(for: result.score)
    }
    
    /// Update the small segment bar (risk indicator) based on score.
    /// - Parameter score: Float from 0.0 (high risk) to 1.0 (very safe).
    private func updateSegments(for score: Float) {
        // Clamp score between 0 and 1 to avoid invalid values
        let clamped = max(0, min(1, score))
        
        let totalSegments = segmentViews.count
        let filledCount: Int
        
        // Decide how many segments to activate based on score
        switch clamped {
        case 0.0..<0.25:
            filledCount = 1    // Very high risk
        case 0.25..<0.5:
            filledCount = 2    // High risk
        case 0.5..<0.75:
            filledCount = 3    // Medium
        case 0.75..<0.95:
            filledCount = 4    // Low risk
        default:
            filledCount = totalSegments // Very low risk (almost safe)
        }
        
        for (index, segment) in segmentViews.enumerated() {
            // Base look: light gray (inactive)
            segment.backgroundColor = UIColor.systemGray5
            
            if index < filledCount {
                // Color for filled segments based on overall level
                let color: UIColor
                switch filledCount {
                case 1:
                    color = .systemRed
                case 2:
                    color = .systemOrange
                case 3:
                    color = .systemYellow
                case 4:
                    color = UIColor.systemGreen.withAlphaComponent(0.7)
                default:
                    color = .systemGreen
                }
                
                UIView.animate(withDuration: 0.25) {
                    segment.backgroundColor = color
                }
            }
        }
    }
    
    /// Setup initial placeholder texts before any analysis.
    private func setupInitialTexts() {
        // Initial guidance text before analysis
        riskLabel.text = "لا يوجد تحليل بعد"
        riskDetailLabel.text = "الصق نص الرسالة في الأعلى ثم اضغط زر التحقق لبدء التحليل."
        
        reasonsLabel.text = "سيتم عرض أسباب الشك هنا بعد تحليل الرسالة."
        tipsLabel.text = "سيتم عرض نصائح التحقق هنا بعد تحليل الرسالة."
        linkStatusLabel.text = "حالة الروابط ستظهر هنا بعد فحص الرسالة."
    }
    
    // MARK: - Actions
    
    /// Handle tap on "Analyze" button.
    @objc private func analyzeButtonTapped() {
        // Get user input from text view
        let text = messageTextView.text
            .trimmingCharacters(in: .whitespacesAndNewlines)
        
        // If empty, show simple alert
        guard !text.isEmpty else {
            showEmptyMessageAlert()
            return
        }
        
        // Call the analyzer (logic is in FraudAnalyzer.swift)
        let result = FraudAnalyzer.analyze(message: text)
        
        // Update UI with analysis result
        configure(with: result, messageText: text)
        
        // Show report alert if needed
        showReportAlertIfNeeded(for: result)
    }

    private func showReportAlertIfNeeded(for result: FraudAnalysisResult) {
        guard result.shouldShowReportNotice,
              let target = result.reportTargetName,
              let message = result.reportMessage else {
            return
        }
        
        let alert = UIAlertController(
            title: "تم تجهيز بلاغ مبدئي",
            message: message,
            preferredStyle: .alert
        )
        
        // Main action, just acknowledge
        alert.addAction(UIAlertAction(title: "الغاء", style: .cancel))
        
        // Optional: button to open help screen or instructions
         alert.addAction(UIAlertAction(title: "تقديم بلاغ فوري", style: .destructive, handler: { _ in
        //     // TODO: Navigate to help screen or open official URL
         }))
        
        present(alert, animated: true)
    }

    
    /// Show an alert when user tries to analyze without providing any text.
    private func showEmptyMessageAlert() {
        let alert = UIAlertController(
            title: "لا يوجد نص",
            message: "انسخ نص الرسالة في الحقل ثم اضغط زر التحقق.",
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: "حسنًا", style: .default, handler: nil))
        present(alert, animated: true)
    }
}

// MARK: - UI Setup & Layout

extension ViewController {
    
    /// Initial UI configuration: styling and properties.
    private func setupUI() {
        // Basic view configuration
        view.backgroundColor = .systemBackground
        title = "تحليل رسالة"
        
        // Add scroll view and content view for better layout on small devices
        view.addSubview(scrollView)
        scrollView.addSubview(contentView)
        
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        contentView.translatesAutoresizingMaskIntoConstraints = false
        
        scrollView.showsVerticalScrollIndicator = false
        scrollView.showsHorizontalScrollIndicator = false

        
        // Helper method to style "card" views
        func styleCard(_ v: UIView) {
            v.backgroundColor = .secondarySystemBackground
            v.layer.cornerRadius = 16
            v.layer.masksToBounds = false
            v.layer.shadowColor = UIColor.black.cgColor
            v.layer.shadowOpacity = 0.05
            v.layer.shadowRadius = 10
            v.layer.shadowOffset = CGSize(width: 0, height: 4)
        }
        
        // Style cards
        styleCard(messageCard)
        styleCard(reasonsCard)
        styleCard(tipsCard)
        styleCard(linkStatusCard)
        
        // Message title label
        messageTitleLabel.text = "الصق نص الرسالة هنا للتحليل"
        messageTitleLabel.font = .boldSystemFont(ofSize: 16)
        messageTitleLabel.textAlignment = .right
        
        // Message text view (editable so user can paste)
        messageTextView.isEditable = true
        messageTextView.isScrollEnabled = false
        messageTextView.backgroundColor = .clear
        messageTextView.font = .systemFont(ofSize: 15)
        messageTextView.textAlignment = .right
        messageTextView.textContainerInset = UIEdgeInsets(top: 8, left: 8, bottom: 8, right: 8)
        messageTextView.dataDetectorTypes = [.link, .phoneNumber]
        
        // Analyze button fixed at bottom
        analyzeButton.setTitle("بدء التحقق من الرسالة", for: .normal)
        analyzeButton.titleLabel?.font = .boldSystemFont(ofSize: 16)
        analyzeButton.backgroundColor = #colorLiteral(red: 0, green: 0.398509115, blue: 0.2687948346, alpha: 1)
        analyzeButton.setTitleColor(.white, for: .normal)
        analyzeButton.layer.cornerRadius = 12
        analyzeButton.addTarget(self, action: #selector(analyzeButtonTapped), for: .touchUpInside)
        analyzeButton.translatesAutoresizingMaskIntoConstraints = false
        
        // Risk labels
        riskLabel.font = .boldSystemFont(ofSize: 18)
        riskLabel.textAlignment = .right
        
        riskDetailLabel.font = .systemFont(ofSize: 14)
        riskDetailLabel.textColor = .secondaryLabel
        riskDetailLabel.numberOfLines = 0
        riskDetailLabel.textAlignment = .right
        
        // Segments stack view (horizontal bar)
        segmentsStackView.axis = .horizontal
        segmentsStackView.alignment = .fill
        segmentsStackView.distribution = .fillEqually
        segmentsStackView.spacing = 6
        
        // Create fixed number of segments (e.g., 5)
        for _ in 0..<5 {
            let seg = UIView()
            seg.layer.cornerRadius = 5
            seg.backgroundColor = .systemGray5
            segmentsStackView.addArrangedSubview(seg)
            segmentViews.append(seg)
        }
        
        // Reasons section
        reasonsTitleLabel.text = "ليش نشتبه في الرسالة؟"
        reasonsTitleLabel.font = .boldSystemFont(ofSize: 16)
        reasonsTitleLabel.textAlignment = .right
        
        reasonsLabel.font = .systemFont(ofSize: 14)
        reasonsLabel.textColor = .label
        reasonsLabel.numberOfLines = 0
        reasonsLabel.textAlignment = .right
        
        // Tips section
        tipsTitleLabel.text = "وش تسوي عشان تتأكد؟"
        tipsTitleLabel.font = .boldSystemFont(ofSize: 16)
        tipsTitleLabel.textAlignment = .right
        
        tipsLabel.font = .systemFont(ofSize: 14)
        tipsLabel.textColor = .label
        tipsLabel.numberOfLines = 0
        tipsLabel.textAlignment = .right
        
        // Link status section
        linkStatusLabel.font = .systemFont(ofSize: 14)
        linkStatusLabel.textColor = .label
        linkStatusLabel.numberOfLines = 0
        linkStatusLabel.textAlignment = .right
        
        // Add subviews to hierarchy
        contentView.addSubview(messageCard)
        messageCard.addSubview(messageTitleLabel)
        messageCard.addSubview(messageTextView)
        
        contentView.addSubview(riskLabel)
        contentView.addSubview(riskDetailLabel)
        contentView.addSubview(segmentsStackView)
        
        contentView.addSubview(reasonsCard)
        reasonsCard.addSubview(reasonsTitleLabel)
        reasonsCard.addSubview(reasonsLabel)
        
        contentView.addSubview(tipsCard)
        tipsCard.addSubview(tipsTitleLabel)
        tipsCard.addSubview(tipsLabel)
        
        contentView.addSubview(linkStatusCard)
        linkStatusCard.addSubview(linkStatusLabel)
        
        view.addSubview(analyzeButton)
        
        // Turn off autoresizing mask translation for Auto Layout
        [
            messageCard, messageTitleLabel, messageTextView,
            riskLabel, riskDetailLabel, segmentsStackView,
            reasonsCard, reasonsTitleLabel, reasonsLabel,
            tipsCard, tipsTitleLabel, tipsLabel,
            linkStatusCard, linkStatusLabel
        ].forEach { $0.translatesAutoresizingMaskIntoConstraints = false }
    }
    
    /// Apply Auto Layout constraints for all UI elements.
    private func layoutUI() {
        let safe = view.safeAreaLayoutGuide
        
        // Button at bottom
        NSLayoutConstraint.activate([
            analyzeButton.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 16),
            analyzeButton.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -16),
            analyzeButton.bottomAnchor.constraint(equalTo: safe.bottomAnchor, constant: -12),
            analyzeButton.heightAnchor.constraint(equalToConstant: 48)
        ])
        
        // Scroll view and content view
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: safe.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            
            contentView.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor),
            contentView.leadingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.leadingAnchor),
            contentView.trailingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.trailingAnchor),
            contentView.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor),
            
            contentView.widthAnchor.constraint(equalTo: scrollView.frameLayoutGuide.widthAnchor)
        ])
        
        // Layout for all UI elements in content view
        NSLayoutConstraint.activate([
            // Message card
            messageCard.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 16),
            messageCard.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            messageCard.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            
            messageTitleLabel.topAnchor.constraint(equalTo: messageCard.topAnchor, constant: 12),
            messageTitleLabel.leadingAnchor.constraint(equalTo: messageCard.leadingAnchor, constant: 12),
            messageTitleLabel.trailingAnchor.constraint(equalTo: messageCard.trailingAnchor, constant: -12),
            
            messageTextView.topAnchor.constraint(equalTo: messageTitleLabel.bottomAnchor, constant: 8),
            messageTextView.leadingAnchor.constraint(equalTo: messageCard.leadingAnchor, constant: 8),
            messageTextView.trailingAnchor.constraint(equalTo: messageCard.trailingAnchor, constant: -8),
            messageTextView.bottomAnchor.constraint(equalTo: messageCard.bottomAnchor, constant: -12),
            
            // Risk labels
            riskLabel.topAnchor.constraint(equalTo: messageCard.bottomAnchor, constant: 16),
            riskLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            riskLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            
            riskDetailLabel.topAnchor.constraint(equalTo: riskLabel.bottomAnchor, constant: 4),
            riskDetailLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            riskDetailLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            
            // Segments bar
            segmentsStackView.topAnchor.constraint(equalTo: riskDetailLabel.bottomAnchor, constant: 10),
            segmentsStackView.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 40),
            segmentsStackView.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -40),
            segmentsStackView.heightAnchor.constraint(equalToConstant: 10),
            
            // Reasons card
            reasonsCard.topAnchor.constraint(equalTo: segmentsStackView.bottomAnchor, constant: 20),
            reasonsCard.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            reasonsCard.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            
            reasonsTitleLabel.topAnchor.constraint(equalTo: reasonsCard.topAnchor, constant: 12),
            reasonsTitleLabel.leadingAnchor.constraint(equalTo: reasonsCard.leadingAnchor, constant: 12),
            reasonsTitleLabel.trailingAnchor.constraint(equalTo: reasonsCard.trailingAnchor, constant: -12),
            
            reasonsLabel.topAnchor.constraint(equalTo: reasonsTitleLabel.bottomAnchor, constant: 8),
            reasonsLabel.leadingAnchor.constraint(equalTo: reasonsCard.leadingAnchor, constant: 12),
            reasonsLabel.trailingAnchor.constraint(equalTo: reasonsCard.trailingAnchor, constant: -12),
            reasonsLabel.bottomAnchor.constraint(equalTo: reasonsCard.bottomAnchor, constant: -12),
            
            // Tips card
            tipsCard.topAnchor.constraint(equalTo: reasonsCard.bottomAnchor, constant: 12),
            tipsCard.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            tipsCard.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            
            tipsTitleLabel.topAnchor.constraint(equalTo: tipsCard.topAnchor, constant: 12),
            tipsTitleLabel.leadingAnchor.constraint(equalTo: tipsCard.leadingAnchor, constant: 12),
            tipsTitleLabel.trailingAnchor.constraint(equalTo: tipsCard.trailingAnchor, constant: -12),
            
            tipsLabel.topAnchor.constraint(equalTo: tipsTitleLabel.bottomAnchor, constant: 8),
            tipsLabel.leadingAnchor.constraint(equalTo: tipsCard.leadingAnchor, constant: 12),
            tipsLabel.trailingAnchor.constraint(equalTo: tipsCard.trailingAnchor, constant: -12),
            tipsLabel.bottomAnchor.constraint(equalTo: tipsCard.bottomAnchor, constant: -12),
            
            // Link status card
            linkStatusCard.topAnchor.constraint(equalTo: tipsCard.bottomAnchor, constant: 12),
            linkStatusCard.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            linkStatusCard.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            linkStatusCard.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -120),

            
            linkStatusLabel.topAnchor.constraint(equalTo: linkStatusCard.topAnchor, constant: 12),
            linkStatusLabel.leadingAnchor.constraint(equalTo: linkStatusCard.leadingAnchor, constant: 12),
            linkStatusLabel.trailingAnchor.constraint(equalTo: linkStatusCard.trailingAnchor, constant: -12),
            linkStatusLabel.bottomAnchor.constraint(equalTo: linkStatusCard.bottomAnchor, constant: -12)
        ])
    }
}

