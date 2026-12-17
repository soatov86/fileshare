// QR Code generator — minimal, internetsiz ishlaydi
// Asos: qrcode-generator (Kazuhiko Arase) soddalashtirilgan
(function() {
    'use strict';

    function QRCode(text, options) {
        options = options || {};
        var size = options.width || 160;
        
        var qr = generateQRMatrix(text);
        var moduleCount = qr.length;
        var cellSize = Math.max(2, Math.floor(size / moduleCount));
        var actualSize = cellSize * moduleCount;
        
        var canvas = document.createElement('canvas');
        canvas.width = actualSize;
        canvas.height = actualSize;
        var ctx = canvas.getContext('2d');
        
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, actualSize, actualSize);
        
        ctx.fillStyle = '#000000';
        for (var row = 0; row < moduleCount; row++) {
            for (var col = 0; col < moduleCount; col++) {
                if (qr[row] && qr[row][col]) {
                    ctx.fillRect(col * cellSize, row * cellSize, cellSize, cellSize);
                }
            }
        }
        
        return canvas;
    }

    function generateQRMatrix(text) {
        // QR Version 1, Error Correction Level L (soddalashtirilgan)
        var version = 1;
        var size = 21;
        var data = text;
        var dataLength = data.length;
        
        // Versiyani tanlash (ma'lumot sig'imi bo'yicha)
        var capacities = [14, 26, 42, 62, 84]; // Version 1-5, Level L
        for (var v = 0; v < capacities.length; v++) {
            if (dataLength <= capacities[v]) {
                version = v + 1;
                size = 17 + 4 * version;
                break;
            }
        }
        if (version > 5) { version = 5; size = 37; }
        
        var modules = [];
        for (var i = 0; i < size; i++) {
            modules[i] = [];
            for (var j = 0; j < size; j++) {
                modules[i][j] = false;
            }
        }
        
        // Finder patterns
        function drawFinder(row, col) {
            for (var r = 0; r < 7; r++) {
                for (var c = 0; c < 7; c++) {
                    if (r === 0 || r === 6 || c === 0 || c === 6 ||
                        (r >= 2 && r <= 4 && c >= 2 && c <= 4)) {
                        modules[row + r][col + c] = true;
                    }
                }
            }
        }
        drawFinder(0, 0);
        drawFinder(0, size - 7);
        drawFinder(size - 7, 0);
        
        // Separators
        for (var i = 0; i < 8; i++) {
            if (i < size) { modules[7][i] = false; modules[i][7] = false; }
            if (size - 8 + i < size) { modules[7][size - 8 + i] = false; }
            if (size - 8 + i < size) { modules[size - 8 + i][7] = false; }
        }
        
        // Timing patterns
        for (var i = 8; i < size - 8; i++) {
            modules[6][i] = (i % 2 === 0);
            modules[i][6] = (i % 2 === 0);
        }
        
        // Alignment pattern (version 2+)
        if (version >= 2) {
            var alignPos = size - 7;
            for (var r = -2; r <= 2; r++) {
                for (var c = -2; c <= 2; c++) {
                    if (Math.abs(r) === 2 || Math.abs(c) === 2 || (r === 0 && c === 0)) {
                        var row = alignPos + r, col = alignPos + c;
                        if (row >= 0 && row < size && col >= 0 && col < size) {
                            modules[row][col] = true;
                        }
                    }
                }
            }
        }
        
        // Format info (Level L, mask 0)
        var formatBits = [1,1,1,0,1,1,1,1,1,0,0,0,1,0,0]; // simplified
        for (var i = 0; i < 15; i++) {
            var bit = formatBits[i] === 1;
            if (i < 6) modules[8][i] = bit;
            else if (i < 8) modules[8 - (i - 6)][8] = bit;
            else if (i === 8) modules[7][8] = bit;
            else if (i === 9) modules[8][8] = bit;
            else modules[14 - i][8] = bit;
        }
        
        // Data encoding (Byte mode, simplified)
        var bits = [];
        // Mode indicator: 0100 (Byte)
        bits.push(0,1,0,0);
        // Character count (8 bits for version 1-9)
        var len = dataLength;
        for (var b = 7; b >= 0; b--) bits.push((len >> b) & 1);
        // Data
        for (var i = 0; i < len; i++) {
            var code = data.charCodeAt(i) & 0xFF;
            for (var b = 7; b >= 0; b--) bits.push((code >> b) & 1);
        }
        // Terminator
        bits.push(0,0,0,0);
        
        // Place data bits
        var bitIndex = 0;
        var row = size - 1;
        var col = size - 1;
        var upward = true;
        
        while (col > 0 && bitIndex < bits.length) {
            if (col === 6) col--; // Skip timing column
            
            for (var i = 0; i < 2 && bitIndex < bits.length; i++) {
                var c = col - i;
                if (c < 0) continue;
                // Skip function patterns
                var isFunction = false;
                if (row < 9 && c < 9) isFunction = true; // Top-left finder+format
                if (row < 9 && c >= size - 8) isFunction = true; // Top-right finder
                if (row >= size - 8 && c < 9) isFunction = true; // Bottom-left finder
                if (row === 6 || c === 6) isFunction = true; // Timing
                
                if (!isFunction) {
                    modules[row][c] = bits[bitIndex] === 1;
                    bitIndex++;
                }
            }
            
            if (upward) {
                row--;
                if (row < 0) { row = 0; upward = false; col -= 2; }
            } else {
                row++;
                if (row >= size) { row = size - 1; upward = true; col -= 2; }
            }
            if (col <= 0) break;
        }
        
        // Apply mask (mask 0: (row + col) % 2 === 0)
        for (var r = 0; r < size; r++) {
            for (var c = 0; c < size; c++) {
                var isFunction = false;
                if (r < 9 && c < 9) isFunction = true;
                if (r < 9 && c >= size - 8) isFunction = true;
                if (r >= size - 8 && c < 9) isFunction = true;
                if (r === 6 || c === 6) isFunction = true;
                if (r === 8 && c < 9) isFunction = true;
                if (c === 8 && r < 9) isFunction = true;
                if (r >= size - 8 && c === 8) isFunction = true;
                
                if (!isFunction && (r + c) % 2 === 0) {
                    modules[r][c] = !modules[r][c];
                }
            }
        }
        
        return modules;
    }

    window.QRCode = QRCode;
})();