import 'dart:math';
import 'dart:convert';

import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as io;
import 'package:shelf_static/shelf_static.dart';


const _allowedOrigins = {'http://localhost:51328', 'http://127.0.0.1:51328'};


Middleware corsMiddleware() {
  return (Handler innerHandler) {
    return (Request request) async {
      final origin = request.headers['origin'];

      if (request.method == 'OPTIONS') {
        final isAllowed = origin != null && _allowedOrigins.contains(origin);
        return Response.ok(
          '',
          headers: {
            if (isAllowed) ...{
              'Access-Control-Allow-Origin': origin!,
              'Access-Control-Allow-Methods': 'GET, OPTIONS',
              'Access-Control-Allow-Headers': 'Content-Type',
              'Access-Control-Max-Age': '3600',
            },
            'Vary': 'Origin',
          },
        );
      }

      final response = await innerHandler(request);

     
      final isAllowed = origin != null && _allowedOrigins.contains(origin);
      if (!isAllowed) return response;

      return response.change(
        headers: {
          ...response.headers,
          'Access-Control-Allow-Origin': origin!,
          'Access-Control-Allow-Methods': 'GET, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Vary': 'Origin',
        },
      );
    };
  };
}

String _generateNonce() {
  final random = Random.secure();
  final bytes = List<int>.generate(16, (_) => random.nextInt(256));
  return base64Url.encode(bytes);
}

String _buildCsp(String nonce) {
  return [
    "default-src 'self'",
    "script-src 'self' 'unsafe-eval' 'unsafe-inline' 'nonce-$nonce' https://www.gstatic.com https://apis.google.com",
    "connect-src 'self' https://api.groq.com",
    "img-src 'self' data: blob: https://www.gstatic.com",
    "style-src 'self' 'unsafe-inline' 'nonce-$nonce' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-src 'none'",
    "frame-ancestors 'none'", 
    "worker-src 'self' blob:",
    "manifest-src 'self'",
    "upgrade-insecure-requests",
  ].join('; ');
}

Middleware securityHeadersMiddleware() {
  return (Handler innerHandler) {
    return (Request request) async {
      final nonce = _generateNonce();

    
      final updatedRequest = request.change(
        context: {...request.context, 'nonce': nonce},
      );

      final response = await innerHandler(updatedRequest);

      return response.change(
        headers: {
          ...response.headers,
          'Content-Security-Policy': _buildCsp(nonce),
          'X-Frame-Options': 'DENY',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'strict-origin-when-cross-origin',
          'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
        },
      );
    };
  };
}

Middleware nonceInjectionMiddleware() {
  return (Handler innerHandler) {
    return (Request request) async {
      final response = await innerHandler(request);

      final contentType = response.headers['content-type'] ?? '';
      if (!contentType.contains('text/html')) return response;

      final nonce = request.context['nonce'] as String?;
      if (nonce == null) return response;

      final body = await response.readAsString();
      final patched = body.replaceAll('{{NONCE}}', nonce);

      return response.change(
        body: patched,
        headers: {
          ...response.headers,
          'content-length': utf8.encode(patched).length.toString(),
          'cache-control': 'no-store, no-cache, must-revalidate',
          'pragma': 'no-cache',
        },
      );
    };
  };
}

void main() async {
  final staticHandler = createStaticHandler(
    'build/web',
    defaultDocument: 'index.html',
  );

  final handler = const Pipeline()
      .addMiddleware(logRequests())
      .addMiddleware(corsMiddleware()) 
      .addMiddleware(
        securityHeadersMiddleware(),
      ) 
      .addMiddleware(
        nonceInjectionMiddleware(),
      ) 
      .addHandler(staticHandler); 

  final server = await io.serve(handler, 'localhost', 51328);
  print('Server running on port ${server.port}');
}
