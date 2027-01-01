import AppKit
import SwiftUI

struct HighlightTextView: NSViewRepresentable {
    let rendered: RenderedText?
    let focus: NSRange?
    let focusToken: Int

    final class Coordinator {
        var shownId: UUID?
        var focusToken = -1
        var pending: NSRange?
        var pendingUntil = Date.distantPast
        var lastWidth: CGFloat = 0
        weak var textView: NSTextView?
        var observer: NSObjectProtocol?

        deinit {
            if let observer { NotificationCenter.default.removeObserver(observer) }
        }

        func watch(_ tv: NSTextView) {
            textView = tv
            tv.postsFrameChangedNotifications = true
            observer = NotificationCenter.default.addObserver(forName: NSView.frameDidChangeNotification, object: tv, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.frameChanged() }
            }
        }

        @MainActor func frameChanged() {
            guard let tv = textView else { return }
            let w = tv.frame.width
            guard abs(w - lastWidth) > 0.5 else { return }
            lastWidth = w
            if let r = pending, Date() < pendingUntil {
                HighlightTextView.scroll(tv, to: r, indicator: false)
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let storage = NSTextStorage()
        let layout = NSLayoutManager()
        layout.allowsNonContiguousLayout = true
        layout.backgroundLayoutEnabled = true
        storage.addLayoutManager(layout)
        let container = NSTextContainer(size: NSSize(width: 100, height: CGFloat.greatestFiniteMagnitude))
        container.widthTracksTextView = true
        container.lineFragmentPadding = 4
        layout.addTextContainer(container)

        let tv = NSTextView(frame: NSRect(x: 0, y: 0, width: 100, height: 100), textContainer: container)
        tv.isEditable = false
        tv.isSelectable = true
        tv.isRichText = false
        tv.importsGraphics = false
        tv.usesFindBar = true
        tv.isIncrementalSearchingEnabled = true
        tv.allowsUndo = false
        tv.textContainerInset = NSSize(width: 10, height: 10)
        tv.drawsBackground = true
        tv.backgroundColor = .textBackgroundColor
        tv.isVerticallyResizable = true
        tv.isHorizontallyResizable = false
        tv.autoresizingMask = [.width]
        tv.minSize = NSSize(width: 0, height: 0)
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.isAutomaticLinkDetectionEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        tv.isContinuousSpellCheckingEnabled = false
        tv.isGrammarCheckingEnabled = false

        let sv = NSScrollView()
        sv.hasVerticalScroller = true
        sv.hasHorizontalScroller = false
        sv.autohidesScrollers = true
        sv.borderType = .noBorder
        sv.drawsBackground = true
        sv.backgroundColor = .textBackgroundColor
        sv.documentView = tv
        context.coordinator.watch(tv)
        return sv
    }

    func updateNSView(_ sv: NSScrollView, context: Context) {
        guard let tv = sv.documentView as? NSTextView else { return }
        let c = context.coordinator
        if rendered?.id != c.shownId {
            c.shownId = rendered?.id
            tv.setSelectedRange(NSRange(location: 0, length: 0))
            tv.textStorage?.setAttributedString(rendered?.text ?? NSAttributedString())
            c.pending = rendered?.initialFocus
            c.pendingUntil = Date().addingTimeInterval(1.5)
            if let r = rendered?.initialFocus {
                HighlightTextView.scroll(tv, to: r, indicator: false)
                DispatchQueue.main.async { HighlightTextView.scroll(tv, to: r, indicator: false) }
            } else {
                tv.scroll(.zero)
            }
        }
        if focusToken != c.focusToken {
            c.focusToken = focusToken
            c.pending = nil
            if let f = focus {
                DispatchQueue.main.async { HighlightTextView.scroll(tv, to: f, indicator: true) }
            }
        }
    }

    static func scroll(_ tv: NSTextView, to range: NSRange, indicator: Bool) {
        guard let lm = tv.layoutManager, let tc = tv.textContainer,
              let length = tv.textStorage?.length, range.location <= length else { return }
        let safe = NSRange(location: range.location, length: min(range.length, length - range.location))
        let head = NSRange(location: safe.location, length: min(safe.length, 1))
        lm.ensureLayout(forCharacterRange: NSRange(location: 0, length: min(length, NSMaxRange(head) + 1)))
        let glyphs = lm.glyphRange(forCharacterRange: head, actualCharacterRange: nil)
        let rect = lm.boundingRect(forGlyphRange: glyphs, in: tc)
        let probe = max(0, rect.minY - 72)
        let lineGlyph = lm.glyphIndex(for: NSPoint(x: 0, y: probe), in: tc)
        let lineTop = probe > 0 ? lm.lineFragmentRect(forGlyphAt: lineGlyph, effectiveRange: nil).minY : 0
        let y = max(0, lineTop + (probe > 0 ? tv.textContainerOrigin.y : 0))
        if let clip = tv.enclosingScrollView?.contentView {
            let maxY = max(0, tv.frame.height - clip.bounds.height)
            clip.scroll(to: NSPoint(x: 0, y: min(y, maxY)))
            tv.enclosingScrollView?.reflectScrolledClipView(clip)
        }
        if indicator && safe.length > 0 {
            tv.setSelectedRange(safe)
            tv.showFindIndicator(for: NSRange(location: safe.location, length: min(safe.length, 400)))
        }
    }
}
