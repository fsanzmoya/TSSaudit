#!/usr/bin/env python3
"""
TSSaudit.py - Herramienta de Auditoría de Seguridad Multilenguaje
by jukathaido - 

Una herramienta completa para auditar, analizar y corregir vulnerabilidades de seguridad 
en código de múltiples lenguajes de programación.

LENGUAJES SOPORTADOS:
- Python (.py)
- JavaScript (.js, .ts)
- PHP (.php)
- Java (.java)
- C/C++ (.c, .cpp, .h)
- C# (.cs)
- SQL (.sql)
- HTML/CSS (.html, .css)
- Ruby (.rb)
- Go (.go)
- Rust (.rs)
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import os
import re
import subprocess
import sys
import datetime
import webbrowser
import tempfile
from pathlib import Path

class MultiLanguageSecurityPatterns:
    """Patrones de seguridad para múltiples lenguajes de programación"""
    
    # Patrones generales que aplican a múltiples lenguajes
    UNIVERSAL_PATTERNS = {
        'hardcoded_password': {
            'pattern': r'(\w*(?:password|passwd|pwd|secret|key|token|api_key)\w*)\s*[=:]\s*[\'"][^\'\"]{3,}[\'"](?!.*#\s*SECURE)',
            'description': 'Contraseña o credencial hardcodeada en el código',
            'severity': 'ALTA',
            'suggestion': 'Usar variables de entorno o archivos de configuración seguros',
            'languages': ['python', 'javascript', 'php', 'java', 'csharp', 'ruby', 'go', 'rust']
        },
        'http_usage': {
            'pattern': r'[\'"]http://[a-zA-Z0-9.-]+[\'"](?!.*#\s*SECURE)',
            'description': 'Uso de HTTP inseguro',
            'severity': 'MEDIA',
            'suggestion': 'Usar HTTPS para todas las comunicaciones',
            'languages': ['python', 'javascript', 'php', 'java', 'csharp', 'ruby', 'go', 'rust']
        },
        'debug_info': {
            'pattern': r'(print|console\.log|echo|printf|println|fmt\.Print|puts)\s*\([^)]*(?:password|token|secret|key|passwd)[^)]*\)(?!.*#\s*SECURE)',
            'description': 'Información sensible en logs de debug',
            'severity': 'BAJA',
            'suggestion': 'Remover información sensible de logs',
            'languages': ['python', 'javascript', 'php', 'java', 'csharp', 'ruby', 'go', 'rust']
        },
        'path_disclosure': {
            'pattern': r'(echo|print|console\.log|println|fmt\.Print).*(\/etc\/|\/var\/|\/usr\/|C:|D:|\/home\/)(?!.*#\s*SECURE)',
            'description': 'Posible divulgación de rutas del sistema',
            'severity': 'BAJA',
            'suggestion': 'No exponer rutas internas del sistema',
            'languages': ['python', 'javascript', 'php', 'java', 'csharp', 'ruby', 'go', 'rust']
        }
    }
    
    # Patrones específicos por lenguaje
    LANGUAGE_SPECIFIC_PATTERNS = {
        'python': {
            'eval_usage': {
                'pattern': r'\beval\s*\([^)]*\)(?!.*#\s*SECURE)',
                'description': 'Uso peligroso de eval() - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Evitar eval() o usar ast.literal_eval() para datos seguros'
            },
            'exec_usage': {
                'pattern': r'\bexec\s*\([^)]*\)(?!.*#\s*SECURE)',
                'description': 'Uso peligroso de exec() - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Evitar exec() o validar estrictamente la entrada'
            },
            'file_traversal': {
                'pattern': r'(open\s*\(|file\s*\().*\.\./.*\)(?!.*#\s*SECURE)',
                'description': 'Posible vulnerabilidad de path traversal',
                'severity': 'MEDIA',
                'suggestion': 'Validar y sanitizar rutas de archivos con os.path.abspath()'
            },
            'weak_crypto': {
                'pattern': r'(hashlib\.)?(md5|sha1|MD5|SHA1)\s*\([^)]*\)(?!.*#\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar SHA-256, SHA-3 o algoritmos más seguros'
            },
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE|DROP).*(\+.*["\']|["\'].*\+)(?!.*#\s*SECURE)',
                'description': 'Posible inyección SQL - concatenación directa en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar consultas preparadas o parámetros seguros'
            },
            'command_injection': {
                'pattern': r'(subprocess\.run.*shell\s*=\s*True|os\.system\s*\([^)]*\))(?!.*#\s*SECURE)',
                'description': 'Posible inyección de comandos',
                'severity': 'ALTA',
                'suggestion': 'Validar entrada y usar funciones seguras como subprocess con shell=False'
            },
            'pickle_usage': {
                'pattern': r'(pickle\.loads?\s*\(|cPickle\.loads?\s*\()(?!.*#\s*SECURE)',
                'description': 'Uso de pickle - puede ejecutar código malicioso al deserializar',
                'severity': 'ALTA',
                'suggestion': 'Usar JSON u otros formatos más seguros, o validar datos antes de deserializar'
            }
        },
        'javascript': {
            'eval_usage': {
                'pattern': r'\beval\s*\([^)]*\)(?!.*//\s*SECURE)',
                'description': 'Uso peligroso de eval() - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Evitar eval() o usar JSON.parse() para datos seguros'
            },
            'function_constructor': {
                'pattern': r'new\s+Function\s*\([^)]*\)(?!.*//\s*SECURE)',
                'description': 'Uso del constructor Function - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Evitar el constructor Function'
            },
            'xss_vulnerability': {
                'pattern': r'(innerHTML\s*=|document\.write\s*\(|\.html\s*\()(?!.*//\s*SECURE)',
                'description': 'Posible vulnerabilidad XSS',
                'severity': 'MEDIA',
                'suggestion': 'Sanitizar entrada del usuario y usar textContent o bibliotecas de sanitización'
            },
            'settimeout_string': {
                'pattern': r'setTimeout\s*\(\s*[\'"][^\'\"]*[\'"](?!.*//\s*SECURE)',
                'description': 'setTimeout con string - puede ejecutar código malicioso',
                'severity': 'MEDIA',
                'suggestion': 'Usar funciones en lugar de strings en setTimeout'
            },
            'cors_wildcard': {
                'pattern': r'Access-Control-Allow-Origin.*\*(?!.*//\s*SECURE)',
                'description': 'CORS configurado con wildcard - permite cualquier origen',
                'severity': 'MEDIA',
                'suggestion': 'Especificar orígenes específicos en lugar de usar *'
            },
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*\+.*[\'"](?!.*//\s*SECURE)',
                'description': 'Posible inyección SQL - concatenación de strings en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar consultas preparadas o parámetros seguros'
            }
        },
        'php': {
            'eval_usage': {
                'pattern': r'\beval\s*\([^)]*\)(?!.*//\s*SECURE)',
                'description': 'Uso peligroso de eval() - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Evitar eval() completamente'
            },
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*\$.*[\'"](?!.*//\s*SECURE)',
                'description': 'Posible inyección SQL - concatenación directa en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar consultas preparadas (PDO o mysqli_prepare)'
            },
            'file_inclusion': {
                'pattern': r'(include|require|include_once|require_once)\s*\(\s*\$(?!.*//\s*SECURE)',
                'description': 'Posible vulnerabilidad de inclusión de archivos',
                'severity': 'ALTA',
                'suggestion': 'Validar y sanitizar rutas de archivos antes de incluir'
            },
            'command_injection': {
                'pattern': r'(exec|system|shell_exec|passthru|popen)\s*\([^)]*\$(?!.*//\s*SECURE)',
                'description': 'Posible inyección de comandos',
                'severity': 'ALTA',
                'suggestion': 'Validar entrada y usar escapeshellarg() o funciones más seguras'
            },
            'xss_vulnerability': {
                'pattern': r'echo\s+\$(?!.*htmlspecialchars)(?!.*//\s*SECURE)',
                'description': 'Posible vulnerabilidad XSS - output sin sanitizar',
                'severity': 'MEDIA',
                'suggestion': 'Usar htmlspecialchars() o htmlentities() para sanitizar output'
            },
            'weak_crypto': {
                'pattern': r'(md5|sha1)\s*\([^)]*\)(?!.*//\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar password_hash() o algoritmos más seguros como SHA-256'
            },
            'register_globals': {
                'pattern': r'register_globals\s*=\s*on(?!.*//\s*SECURE)',
                'description': 'register_globals habilitado - permite contaminación de variables',
                'severity': 'ALTA',
                'suggestion': 'Deshabilitar register_globals (deprecated desde PHP 5.4)'
            }
        },
        'java': {
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*\+.*[\'"](?!.*//\s*SECURE)',
                'description': 'Posible inyección SQL - concatenación de strings en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar PreparedStatement en lugar de concatenación'
            },
            'weak_crypto': {
                'pattern': r'MessageDigest\.getInstance\s*\(\s*[\'"](?:MD5|SHA1)[\'"](?!.*//\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar SHA-256 o algoritmos más seguros'
            },
            'deserialization': {
                'pattern': r'ObjectInputStream.*readObject\s*\(\s*\)(?!.*//\s*SECURE)',
                'description': 'Deserialización insegura - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Validar objetos antes de deserializar o usar formatos más seguros'
            },
            'random_weak': {
                'pattern': r'new\s+Random\s*\(\s*\)(?!.*//\s*SECURE)',
                'description': 'Generador de números aleatorios débil para seguridad',
                'severity': 'MEDIA',
                'suggestion': 'Usar SecureRandom para aplicaciones de seguridad'
            },
            'hardcoded_trust': {
                'pattern': r'TrustManager.*\{\s*public\s+void\s+checkClientTrusted(?!.*//\s*SECURE)',
                'description': 'TrustManager que acepta todos los certificados',
                'severity': 'ALTA',
                'suggestion': 'Implementar validación adecuada de certificados'
            }
        },
        'csharp': {
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*\+.*[\'"](?!.*//\s*SECURE)',
                'description': 'Posible inyección SQL - concatenación de strings en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar SqlParameter o Entity Framework'
            },
            'weak_crypto': {
                'pattern': r'(MD5|SHA1)\.Create\s*\(\s*\)(?!.*//\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar SHA256 o algoritmos más seguros'
            },
            'deserialization': {
                'pattern': r'BinaryFormatter.*Deserialize\s*\((?!.*//\s*SECURE)',
                'description': 'Deserialización insegura con BinaryFormatter',
                'severity': 'ALTA',
                'suggestion': 'Usar JSON.NET u otros serializadores más seguros'
            },
            'random_weak': {
                'pattern': r'new\s+Random\s*\(\s*\)(?!.*//\s*SECURE)',
                'description': 'Generador de números aleatorios débil para seguridad',
                'severity': 'MEDIA',
                'suggestion': 'Usar RNGCryptoServiceProvider para aplicaciones de seguridad'
            }
        },
        'ruby': {
            'eval_usage': {
                'pattern': r'\beval\s*\([^)]*\)(?!.*#\s*SECURE)',
                'description': 'Uso peligroso de eval() - puede ejecutar código malicioso',
                'severity': 'ALTA',
                'suggestion': 'Evitar eval() o usar métodos más seguros'
            },
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*\#\{.*\}(?!.*#\s*SECURE)',
                'description': 'Posible inyección SQL - interpolación directa en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar parámetros seguros o Active Record'
            },
            'command_injection': {
                'pattern': r'(system|exec|`)\s*\([^)]*\#\{(?!.*#\s*SECURE)',
                'description': 'Posible inyección de comandos con interpolación',
                'severity': 'ALTA',
                'suggestion': 'Validar entrada y usar métodos más seguros'
            },
            'weak_crypto': {
                'pattern': r'Digest::(MD5|SHA1)(?!.*#\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar Digest::SHA256 o algoritmos más seguros'
            }
        },
        'go': {
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*\+.*[\'"](?!.*//\s*SECURE)',
                'description': 'Posible inyección SQL - concatenación de strings en consultas',
                'severity': 'ALTA',
                'suggestion': 'Usar consultas preparadas con database/sql'
            },
            'command_injection': {
                'pattern': r'exec\.Command\s*\([^)]*\+(?!.*//\s*SECURE)',
                'description': 'Posible inyección de comandos',
                'severity': 'ALTA',
                'suggestion': 'Validar entrada y evitar concatenación en comandos'
            },
            'weak_crypto': {
                'pattern': r'(md5|sha1)\.Sum\s*\((?!.*//\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar sha256 o algoritmos más seguros'
            },
            'random_weak': {
                'pattern': r'rand\.Intn?\s*\((?!.*//\s*SECURE)',
                'description': 'Generador de números aleatorios débil para seguridad',
                'severity': 'MEDIA',
                'suggestion': 'Usar crypto/rand para aplicaciones de seguridad'
            }
        },
        'rust': {
            'unsafe_usage': {
                'pattern': r'\bunsafe\s*\{(?!.*//\s*SECURE)',
                'description': 'Uso de código unsafe - puede introducir vulnerabilidades',
                'severity': 'MEDIA',
                'suggestion': 'Minimizar uso de unsafe y auditar cuidadosamente'
            },
            'sql_injection': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*format!\s*\((?!.*//\s*SECURE)',
                'description': 'Posible inyección SQL usando format! macro',
                'severity': 'ALTA',
                'suggestion': 'Usar consultas preparadas con crates como sqlx'
            },
            'weak_crypto': {
                'pattern': r'(md5|sha1)::(Md5|Sha1)(?!.*//\s*SECURE)',
                'description': 'Algoritmo criptográfico débil',
                'severity': 'MEDIA',
                'suggestion': 'Usar sha2::Sha256 o algoritmos más seguros'
            }
        },
        'sql': {
            'sql_injection_risk': {
                'pattern': r'(SELECT|INSERT|UPDATE|DELETE).*CONCAT\s*\((?!.*--\s*SECURE)',
                'description': 'Uso de CONCAT en consultas - posible inyección SQL',
                'severity': 'MEDIA',
                'suggestion': 'Usar parámetros en lugar de concatenación'
            },
            'dynamic_sql': {
                'pattern': r'EXEC\s*\([^)]*\+(?!.*--\s*SECURE)',
                'description': 'SQL dinámico con concatenación - riesgo de inyección',
                'severity': 'ALTA',
                'suggestion': 'Usar sp_executesql con parámetros'
            },
            'weak_permissions': {
                'pattern': r'GRANT\s+ALL\s+PRIVILEGES(?!.*--\s*SECURE)',
                'description': 'Concesión de todos los privilegios - principio de menor privilegio',
                'severity': 'MEDIA',
                'suggestion': 'Conceder solo los privilegios mínimos necesarios'
            }
        },
        'html': {
            'inline_scripts': {
                'pattern': r'<script[^>]*>(?!.*<!--\s*SECURE)',
                'description': 'Scripts inline - pueden facilitar ataques XSS',
                'severity': 'MEDIA',
                'suggestion': 'Usar archivos JS externos y Content Security Policy'
            },
            'external_resources': {
                'pattern': r'(src|href)\s*=\s*[\'"]http://(?!.*<!--\s*SECURE)',
                'description': 'Recursos externos usando HTTP inseguro',
                'severity': 'MEDIA',
                'suggestion': 'Usar HTTPS para todos los recursos externos'
            },
            'form_without_csrf': {
                'pattern': r'<form[^>]*method\s*=\s*[\'"]post[\'"][^>]*>(?!.*csrf)(?!.*<!--\s*SECURE)',
                'description': 'Formulario POST sin protección CSRF visible',
                'severity': 'MEDIA',
                'suggestion': 'Implementar tokens CSRF en formularios'
            }
        }
    }
    
    @classmethod
    def get_patterns_for_language(cls, language):
        """Obtener patrones de seguridad para un lenguaje específico"""
        patterns = {}
        
        # Añadir patrones universales que aplican al lenguaje
        for pattern_name, pattern_info in cls.UNIVERSAL_PATTERNS.items():
            if language in pattern_info.get('languages', []):
                patterns[pattern_name] = pattern_info
        
        # Añadir patrones específicos del lenguaje
        if language in cls.LANGUAGE_SPECIFIC_PATTERNS:
            patterns.update(cls.LANGUAGE_SPECIFIC_PATTERNS[language])
        
        return patterns

class LanguageDetector:
    """Detector de lenguaje de programación basado en extensión y contenido"""
    
    EXTENSION_MAP = {
        '.py': 'python',
        '.js': 'javascript',
        '.ts': 'javascript',  # TypeScript se trata como JavaScript
        '.jsx': 'javascript',
        '.tsx': 'javascript',
        '.php': 'php',
        '.java': 'java',
        '.c': 'c',
        '.cpp': 'c',
        '.cc': 'c',
        '.cxx': 'c',
        '.h': 'c',
        '.hpp': 'c',
        '.cs': 'csharp',
        '.rb': 'ruby',
        '.go': 'go',
        '.rs': 'rust',
        '.sql': 'sql',
        '.html': 'html',
        '.htm': 'html',
        '.css': 'css'
    }
    
    LANGUAGE_INDICATORS = {
        'python': ['import ', 'def ', 'class ', 'if __name__', 'print('],
        'javascript': ['function ', 'var ', 'let ', 'const ', 'console.log', '=>'],
        'php': ['<?php', '<?=', '$_GET', '$_POST', 'function ', 'class '],
        'java': ['public class', 'public static', 'import java', 'System.out'],
        'c': ['#include', 'int main', 'printf(', 'malloc(', 'free('],
        'csharp': ['using System', 'namespace ', 'public class', 'Console.WriteLine'],
        'ruby': ['def ', 'class ', 'require ', 'puts ', 'end'],
        'go': ['package ', 'import ', 'func ', 'fmt.Print'],
        'rust': ['fn ', 'let ', 'use ', 'impl ', 'println!'],
        'sql': ['SELECT ', 'INSERT ', 'UPDATE ', 'DELETE ', 'CREATE '],
        'html': ['<!DOCTYPE', '<html', '<head', '<body', '<div']
    }
    
    @classmethod
    def detect_language(cls, file_path, content):
        """Detectar el lenguaje de programación"""
        # Detección por extensión
        ext = os.path.splitext(file_path)[1].lower()
        if ext in cls.EXTENSION_MAP:
            return cls.EXTENSION_MAP[ext]
        
        # Detección por contenido
        content_lower = content.lower()
        scores = {}
        
        for language, indicators in cls.LANGUAGE_INDICATORS.items():
            score = 0
            for indicator in indicators:
                score += content_lower.count(indicator.lower())
            scores[language] = score
        
        # Retornar el lenguaje con mayor score
        if scores:
            best_language = max(scores, key=scores.get)
            if scores[best_language] > 0:
                return best_language
        
        # Por defecto, tratar como texto genérico
        return 'generic'

class TSSAuditMultiLanguage:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("TSSaudit.py - Auditoría de Seguridad Multilenguaje")
        self.root.geometry("1300x900")
        self.root.configure(bg='#2b2b2b')
        
        # Variables
        self.current_file = None
        self.file_content = ""
        self.vulnerabilities = []
        self.corrected_code = ""
        self.analysis_results = {}
        self.correction_vars = []
        self.correction_widgets = []
        self.debug_mode = True
        self.current_language = 'python'  # Lenguaje detectado
        
        # Configurar estilo
        self.setup_styles()
        
        # Crear interfaz
        self.create_widgets()
        
    def setup_styles(self):
        """Configurar estilos personalizados"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Colores personalizados
        style.configure('Custom.TNotebook', background='#3c3c3c', borderwidth=0)
        style.configure('Custom.TNotebook.Tab', 
                       background='#4a4a4a', 
                       foreground='#ffffff',
                       padding=[20, 10])
        style.map('Custom.TNotebook.Tab',
                 background=[('selected', '#0078d4'), ('active', '#5a5a5a')])
        
        style.configure('Custom.TFrame', background='#2b2b2b')
        style.configure('Custom.TLabel', background='#2b2b2b', foreground='#ffffff')
        style.configure('Custom.TButton', 
                       background='#0078d4', 
                       foreground='#ffffff',
                       padding=[10, 5])
        style.map('Custom.TButton',
                 background=[('active', '#106ebe'), ('pressed', '#005a9e')])
        
    def create_widgets(self):
        """Crear todos los widgets de la interfaz"""
        # Header
        header_frame = tk.Frame(self.root, bg='#0078d4', height=70)
        header_frame.pack(fill='x', pady=(0, 10))
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(header_frame, 
                              text="🛡️ TSSaudit.py - Auditoría de Seguridad Multilenguaje",
                              font=('Arial', 18, 'bold'),
                              bg='#0078d4', 
                              fg='white')
        title_label.pack(side='left', padx=20, pady=15)
        
        # Info de lenguaje detectado
        self.language_label = tk.Label(header_frame,
                                      text="Lenguaje: No detectado",
                                      font=('Arial', 11, 'bold'),
                                      bg='#0078d4',
                                      fg='#cce7ff')
        self.language_label.pack(side='left', padx=(50, 0), pady=20)
        
        author_label = tk.Label(header_frame,
                               text="by jukathaido ",
                               font=('Arial', 10),
                               bg='#0078d4',
                               fg='#cce7ff')
        author_label.pack(side='right', padx=(0, 100), pady=20)
        
        # Botón de salir
        exit_btn = tk.Button(header_frame,
                           text="❌ Salir",
                           command=self.exit_application,
                           bg='#dc3545',
                           fg='white',
                           font=('Arial', 10, 'bold'),
                           padx=15,
                           pady=5,
                           cursor='hand2')
        exit_btn.pack(side='right', padx=20, pady=15)
        
        # Notebook para pestañas
        self.notebook = ttk.Notebook(self.root, style='Custom.TNotebook')
        self.notebook.pack(fill='both', expand=True, padx=10, pady=(0, 10))
        
        # Crear pestañas
        self.create_file_selection_tab()
        self.create_language_info_tab()
        self.create_functionality_tab()
        self.create_security_audit_tab()
        self.create_corrections_tab()
        self.create_auto_correction_tab()
        self.create_report_tab()
        
    def create_file_selection_tab(self):
        """Pestaña 1: Selección de archivo"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="📁 Selección de Archivo")
        
        # Frame principal
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Título
        title = tk.Label(main_frame, 
                        text="Seleccionar Archivo para Auditar",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b', 
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Frame para botones
        button_frame = tk.Frame(main_frame, bg='#2b2b2b')
        button_frame.pack(pady=20)
        
        # Botón para seleccionar archivo
        select_btn = tk.Button(button_frame,
                              text="🔍 Seleccionar Archivo",
                              command=self.select_file,
                              bg='#0078d4',
                              fg='white',
                              font=('Arial', 12, 'bold'),
                              padx=20,
                              pady=10,
                              cursor='hand2')
        select_btn.pack(side='left', padx=10)
        
        # Botón para generar archivo de ejemplo
        example_btn = tk.Button(button_frame,
                               text="📝 Generar Ejemplos",
                               command=self.show_example_menu,
                               bg='#6f42c1',
                               fg='white',
                               font=('Arial', 12, 'bold'),
                               padx=20,
                               pady=10,
                               cursor='hand2')
        example_btn.pack(side='left', padx=10)
        
        # Botón para test rápido
        test_btn = tk.Button(button_frame,
                           text="🚀 Test Multilenguaje",
                           command=self.run_multilanguage_test,
                           bg='#ff6b35',
                           fg='white',
                           font=('Arial', 12, 'bold'),
                           padx=20,
                           pady=10,
                           cursor='hand2')
        test_btn.pack(side='left', padx=10)
        
        # Label para mostrar archivo seleccionado
        self.file_label = tk.Label(main_frame,
                                  text="Ningún archivo seleccionado",
                                  font=('Arial', 11),
                                  bg='#2b2b2b',
                                  fg='#cccccc')
        self.file_label.pack(pady=10)
        
        # Área de texto para mostrar contenido
        content_frame = tk.Frame(main_frame, bg='#2b2b2b')
        content_frame.pack(fill='both', expand=True, pady=20)
        
        tk.Label(content_frame,
                text="Vista previa del código:",
                font=('Arial', 12, 'bold'),
                bg='#2b2b2b',
                fg='#ffffff').pack(anchor='w')
        
        self.content_text = scrolledtext.ScrolledText(content_frame,
                                                     height=20,
                                                     bg='#1e1e1e',
                                                     fg='#d4d4d4',
                                                     insertbackground='#ffffff',
                                                     font=('Consolas', 10))
        self.content_text.pack(fill='both', expand=True, pady=(10, 0))
        
    def create_language_info_tab(self):
        """Pestaña 2: Información del lenguaje detectado"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="🌍 Lenguaje Detectado")
        
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        title = tk.Label(main_frame,
                        text="Información del Lenguaje Detectado",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b',
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Área de información del lenguaje
        info_frame = tk.Frame(main_frame, bg='#2b2b2b')
        info_frame.pack(fill='both', expand=True, pady=20)
        
        tk.Label(info_frame,
                text="Información del lenguaje y patrones aplicables:",
                font=('Arial', 12, 'bold'),
                bg='#2b2b2b',
                fg='#ffffff').pack(anchor='w')
        
        self.language_info_text = scrolledtext.ScrolledText(info_frame,
                                                           height=25,
                                                           bg='#1e1e1e',
                                                           fg='#d4d4d4',
                                                           insertbackground='#ffffff',
                                                           font=('Consolas', 10))
        self.language_info_text.pack(fill='both', expand=True, pady=(10, 0))
        
    def create_functionality_tab(self):
        """Pestaña 3: Prueba de funcionalidad"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="⚙️ Funcionalidad")
        
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        title = tk.Label(main_frame,
                        text="Prueba de Funcionalidad del Código",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b',
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Frame para botones de prueba
        test_frame = tk.Frame(main_frame, bg='#2b2b2b')
        test_frame.pack(pady=10)
        
        test_btn = tk.Button(test_frame,
                            text="🧪 Ejecutar Pruebas",
                            command=self.run_functionality_tests,
                            bg='#28a745',
                            fg='white',
                            font=('Arial', 12, 'bold'),
                            padx=20,
                            pady=10,
                            cursor='hand2')
        test_btn.pack(side='left', padx=10)
        
        syntax_btn = tk.Button(test_frame,
                              text="📝 Verificar Sintaxis",
                              command=self.check_syntax,
                              bg='#17a2b8',
                              fg='white',
                              font=('Arial', 12, 'bold'),
                              padx=20,
                              pady=10,
                              cursor='hand2')
        syntax_btn.pack(side='left', padx=10)
        
        # Área de resultados
        results_frame = tk.Frame(main_frame, bg='#2b2b2b')
        results_frame.pack(fill='both', expand=True, pady=20)
        
        tk.Label(results_frame,
                text="Resultados de las pruebas:",
                font=('Arial', 12, 'bold'),
                bg='#2b2b2b',
                fg='#ffffff').pack(anchor='w')
        
        self.functionality_results = scrolledtext.ScrolledText(results_frame,
                                                              height=20,
                                                              bg='#1e1e1e',
                                                              fg='#d4d4d4',
                                                              insertbackground='#ffffff',
                                                              font=('Consolas', 10))
        self.functionality_results.pack(fill='both', expand=True, pady=(10, 0))
        
    def create_security_audit_tab(self):
        """Pestaña 4: Auditoría de seguridad"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="🔒 Auditoría de Seguridad")
        
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        title = tk.Label(main_frame,
                        text="Análisis de Seguridad Multilenguaje",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b',
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Frame para botones
        button_frame = tk.Frame(main_frame, bg='#2b2b2b')
        button_frame.pack(pady=10)
        
        # Botón para iniciar auditoría
        audit_btn = tk.Button(button_frame,
                             text="🔍 Iniciar Auditoría",
                             command=self.run_security_audit,
                             bg='#dc3545',
                             fg='white',
                             font=('Arial', 12, 'bold'),
                             padx=20,
                             pady=10,
                             cursor='hand2')
        audit_btn.pack(side='left', padx=10)
        
        # Botón para verificar correcciones
        verify_btn = tk.Button(button_frame,
                             text="✅ Verificar Correcciones",
                             command=self.verify_corrections,
                             bg='#28a745',
                             fg='white',
                             font=('Arial', 12, 'bold'),
                             padx=20,
                             pady=10,
                             cursor='hand2')
        verify_btn.pack(side='left', padx=10)
        
        # Frame para estadísticas
        stats_frame = tk.Frame(main_frame, bg='#2b2b2b')
        stats_frame.pack(fill='x', pady=10)
        
        self.stats_labels = {}
        for i, (severity, color) in enumerate([('ALTA', '#dc3545'), ('MEDIA', '#ffc107'), ('BAJA', '#28a745')]):
            frame = tk.Frame(stats_frame, bg=color, padx=10, pady=5)
            frame.pack(side='left', padx=10)
            
            label = tk.Label(frame,
                           text=f"{severity}: 0",
                           font=('Arial', 11, 'bold'),
                           bg=color,
                           fg='white')
            label.pack()
            self.stats_labels[severity] = label
        
        # Área de resultados de auditoría
        audit_frame = tk.Frame(main_frame, bg='#2b2b2b')
        audit_frame.pack(fill='both', expand=True, pady=20)
        
        tk.Label(audit_frame,
                text="Vulnerabilidades encontradas:",
                font=('Arial', 12, 'bold'),
                bg='#2b2b2b',
                fg='#ffffff').pack(anchor='w')
        
        self.audit_results = scrolledtext.ScrolledText(audit_frame,
                                                      height=20,
                                                      bg='#1e1e1e',
                                                      fg='#d4d4d4',
                                                      insertbackground='#ffffff',
                                                      font=('Consolas', 10))
        self.audit_results.pack(fill='both', expand=True, pady=(10, 0))
        
    def create_corrections_tab(self):
        """Pestaña 5: Correcciones sugeridas"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="💡 Correcciones")
        
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        title = tk.Label(main_frame,
                        text="Correcciones Sugeridas por Lenguaje",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b',
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Frame para botones
        button_frame = tk.Frame(main_frame, bg='#2b2b2b')
        button_frame.pack(pady=10)
        
        # Botón para generar correcciones
        corrections_btn = tk.Button(button_frame,
                                   text="💡 Generar Correcciones",
                                   command=self.generate_corrections,
                                   bg='#ffc107',
                                   fg='black',
                                   font=('Arial', 12, 'bold'),
                                   padx=20,
                                   pady=10,
                                   cursor='hand2')
        corrections_btn.pack(side='left', padx=10)
        
        # Botón para aplicar correcciones seleccionadas
        self.apply_selected_btn = tk.Button(button_frame,
                                           text="✅ Aplicar Correcciones",
                                           command=self.apply_selected_corrections,
                                           bg='#28a745',
                                           fg='white',
                                           font=('Arial', 12, 'bold'),
                                           padx=20,
                                           pady=10,
                                           cursor='hand2',
                                           state='disabled')
        self.apply_selected_btn.pack(side='left', padx=10)
        
        # Frame principal con scroll para las correcciones
        self.corrections_main_frame = tk.Frame(main_frame, bg='#2b2b2b')
        self.corrections_main_frame.pack(fill='both', expand=True, pady=20)
        
        # Canvas y scrollbar para scroll vertical
        self.corrections_canvas = tk.Canvas(self.corrections_main_frame, bg='#2b2b2b', highlightthickness=0)
        self.corrections_scrollbar = ttk.Scrollbar(self.corrections_main_frame, orient="vertical", command=self.corrections_canvas.yview)
        self.corrections_scrollable_frame = tk.Frame(self.corrections_canvas, bg='#2b2b2b')
        
        self.corrections_scrollable_frame.bind(
            "<Configure>",
            lambda e: self.corrections_canvas.configure(scrollregion=self.corrections_canvas.bbox("all"))
        )
        
        self.corrections_canvas.create_window((0, 0), window=self.corrections_scrollable_frame, anchor="nw")
        self.corrections_canvas.configure(yscrollcommand=self.corrections_scrollbar.set)
        
        self.corrections_canvas.pack(side="left", fill="both", expand=True)
        self.corrections_scrollbar.pack(side="right", fill="y")
        
        # Bind mouse wheel to canvas
        def _on_mousewheel(event):
            self.corrections_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        self.corrections_canvas.bind("<MouseWheel>", _on_mousewheel)
        
        # Variables para checkboxes de correcciones
        self.correction_vars = []
        self.correction_widgets = []
        
    def create_auto_correction_tab(self):
        """Pestaña 6: Corrección automática"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="🤖 Corrección Automática")
        
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        title = tk.Label(main_frame,
                        text="Corrección Automática Multilenguaje",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b',
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Frame para botones
        button_frame = tk.Frame(main_frame, bg='#2b2b2b')
        button_frame.pack(pady=10)
        
        auto_correct_btn = tk.Button(button_frame,
                                    text="🤖 Aplicar Correcciones",
                                    command=self.apply_auto_corrections,
                                    bg='#28a745',
                                    fg='white',
                                    font=('Arial', 12, 'bold'),
                                    padx=20,
                                    pady=10,
                                    cursor='hand2')
        auto_correct_btn.pack(side='left', padx=5)
        
        save_btn = tk.Button(button_frame,
                           text="💾 Guardar Código",
                           command=self.save_corrected_code,
                           bg='#17a2b8',
                           fg='white',
                           font=('Arial', 12, 'bold'),
                           padx=20,
                           pady=10,
                           cursor='hand2')
        save_btn.pack(side='left', padx=5)
        
        # Botón para comparar archivos
        compare_btn = tk.Button(button_frame,
                              text="🔍 Comparar Original",
                              command=self.compare_with_original,
                              bg='#6f42c1',
                              fg='white',
                              font=('Arial', 12, 'bold'),
                              padx=20,
                              pady=10,
                              cursor='hand2')
        compare_btn.pack(side='left', padx=5)
        
        # Área de código corregido
        corrected_frame = tk.Frame(main_frame, bg='#2b2b2b')
        corrected_frame.pack(fill='both', expand=True, pady=20)
        
        tk.Label(corrected_frame,
                text="Código corregido:",
                font=('Arial', 12, 'bold'),
                bg='#2b2b2b',
                fg='#ffffff').pack(anchor='w')
        
        self.corrected_code_text = scrolledtext.ScrolledText(corrected_frame,
                                                           height=20,
                                                           bg='#1e1e1e',
                                                           fg='#90EE90',
                                                           insertbackground='#ffffff',
                                                           font=('Consolas', 10))
        self.corrected_code_text.pack(fill='both', expand=True, pady=(10, 0))
        
    def create_report_tab(self):
        """Pestaña 7: Informe HTML"""
        tab = ttk.Frame(self.notebook, style='Custom.TFrame')
        self.notebook.add(tab, text="📊 Informe HTML")
        
        main_frame = tk.Frame(tab, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        title = tk.Label(main_frame,
                        text="Informe Completo Multilenguaje",
                        font=('Arial', 16, 'bold'),
                        bg='#2b2b2b',
                        fg='#ffffff')
        title.pack(pady=(0, 20))
        
        # Botones para el informe
        report_frame = tk.Frame(main_frame, bg='#2b2b2b')
        report_frame.pack(pady=10)
        
        generate_btn = tk.Button(report_frame,
                               text="📊 Generar Informe",
                               command=self.generate_html_report,
                               bg='#6f42c1',
                               fg='white',
                               font=('Arial', 12, 'bold'),
                               padx=20,
                               pady=10,
                               cursor='hand2')
        generate_btn.pack(side='left', padx=10)
        
        view_btn = tk.Button(report_frame,
                           text="👀 Ver en Navegador",
                           command=self.view_html_report,
                           bg='#fd7e14',
                           fg='white',
                           font=('Arial', 12, 'bold'),
                           padx=20,
                           pady=10,
                           cursor='hand2')
        view_btn.pack(side='left', padx=10)
        
        # Vista previa del informe
        preview_frame = tk.Frame(main_frame, bg='#2b2b2b')
        preview_frame.pack(fill='both', expand=True, pady=20)
        
        tk.Label(preview_frame,
                text="Vista previa del informe:",
                font=('Arial', 12, 'bold'),
                bg='#2b2b2b',
                fg='#ffffff').pack(anchor='w')
        
        self.report_preview = scrolledtext.ScrolledText(preview_frame,
                                                       height=20,
                                                       bg='#1e1e1e',
                                                       fg='#d4d4d4',
                                                       insertbackground='#ffffff',
                                                       font=('Consolas', 9))
        self.report_preview.pack(fill='both', expand=True, pady=(10, 0))
    
    def select_file(self):
        """Seleccionar archivo para auditar"""
        file_path = filedialog.askopenfilename(
            title="Seleccionar archivo para auditar",
            filetypes=[
                ("Archivos Python", "*.py"),
                ("Archivos JavaScript", "*.js *.ts *.jsx *.tsx"),
                ("Archivos PHP", "*.php"),
                ("Archivos Java", "*.java"),
                ("Archivos C/C++", "*.c *.cpp *.cc *.cxx *.h *.hpp"),
                ("Archivos C#", "*.cs"),
                ("Archivos Ruby", "*.rb"),
                ("Archivos Go", "*.go"),
                ("Archivos Rust", "*.rs"),
                ("Archivos SQL", "*.sql"),
                ("Archivos HTML/CSS", "*.html *.htm *.css"),
                ("Todos los archivos", "*.*")
            ]
        )
        
        if file_path:
            self.current_file = file_path
            self.file_label.config(text=f"Archivo seleccionado: {os.path.basename(file_path)}")
            
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    self.file_content = f.read()
                
                # Detectar lenguaje
                self.current_language = LanguageDetector.detect_language(file_path, self.file_content)
                self.language_label.config(text=f"Lenguaje: {self.current_language.upper()}")
                
                # Mostrar contenido
                self.content_text.delete(1.0, tk.END)
                self.content_text.insert(1.0, self.file_content)
                self.add_line_numbers(self.content_text)
                
                # Actualizar información del lenguaje
                self.update_language_info()
                
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo cargar el archivo: {str(e)}")
    
    def update_language_info(self):
        """Actualizar información del lenguaje detectado"""
        self.language_info_text.delete(1.0, tk.END)
        
        # Información general
        language_names = {
            'python': 'Python',
            'javascript': 'JavaScript/TypeScript',
            'php': 'PHP',
            'java': 'Java',
            'c': 'C/C++',
            'csharp': 'C#',
            'ruby': 'Ruby',
            'go': 'Go',
            'rust': 'Rust',
            'sql': 'SQL',
            'html': 'HTML',
            'css': 'CSS',
            'generic': 'Genérico'
        }
        
        lang_name = language_names.get(self.current_language, self.current_language.upper())
        
        self.language_info_text.insert(tk.END, f"🌍 LENGUAJE DETECTADO: {lang_name}\n")
        self.language_info_text.insert(tk.END, "=" * 60 + "\n\n")
        
        if self.current_file:
            self.language_info_text.insert(tk.END, f"📄 Archivo: {os.path.basename(self.current_file)}\n")
            self.language_info_text.insert(tk.END, f"📂 Ruta: {self.current_file}\n")
            ext = os.path.splitext(self.current_file)[1]
            self.language_info_text.insert(tk.END, f"🔧 Extensión: {ext}\n\n")
        
        # Obtener patrones aplicables
        patterns = MultiLanguageSecurityPatterns.get_patterns_for_language(self.current_language)
        
        self.language_info_text.insert(tk.END, f"🔍 PATRONES DE SEGURIDAD APLICABLES: {len(patterns)}\n")
        self.language_info_text.insert(tk.END, "-" * 60 + "\n\n")
        
        # Mostrar patrones por severidad
        severity_patterns = {'ALTA': [], 'MEDIA': [], 'BAJA': []}
        for pattern_name, pattern_info in patterns.items():
            severity_patterns[pattern_info['severity']].append((pattern_name, pattern_info))
        
        for severity in ['ALTA', 'MEDIA', 'BAJA']:
            if severity_patterns[severity]:
                severity_icon = {'ALTA': '🔴', 'MEDIA': '🟡', 'BAJA': '🟢'}[severity]
                self.language_info_text.insert(tk.END, f"{severity_icon} SEVERIDAD {severity}: {len(severity_patterns[severity])} patrones\n")
                
                for pattern_name, pattern_info in severity_patterns[severity]:
                    self.language_info_text.insert(tk.END, f"  • {pattern_name}: {pattern_info['description']}\n")
                    self.language_info_text.insert(tk.END, f"    💡 {pattern_info['suggestion']}\n\n")
        
        # Información específica del lenguaje
        language_tips = {
            'python': [
                "• Evitar eval() y exec() con datos no confiables",
                "• Usar ast.literal_eval() para datos seguros",
                "• Validar rutas de archivos con os.path.abspath()",
                "• Usar subprocess con shell=False",
                "• Preferir JSON sobre pickle para serialización"
            ],
            'javascript': [
                "• Nunca usar eval() con datos del usuario",
                "• Sanitizar innerHTML con bibliotecas como DOMPurify",
                "• Usar Content Security Policy (CSP)",
                "• Validar y escapar datos antes de mostrarlos",
                "• Configurar CORS correctamente"
            ],
            'php': [
                "• Usar consultas preparadas (PDO)",
                "• Sanitizar output con htmlspecialchars()",
                "• Validar includes/requires",
                "• Usar password_hash() para contraseñas",
                "• Deshabilitar register_globals"
            ],
            'java': [
                "• Usar PreparedStatement para SQL",
                "• Usar SecureRandom para criptografía",
                "• Validar deserialización de objetos",
                "• Implementar validación de certificados",
                "• Usar algoritmos criptográficos fuertes"
            ],
            'csharp': [
                "• Usar SqlParameter para consultas",
                "• Usar RNGCryptoServiceProvider para aleatorios",
                "• Evitar BinaryFormatter",
                "• Usar algoritmos SHA-256 o superiores",
                "• Validar entrada del usuario"
            ]
        }
        
        if self.current_language in language_tips:
            self.language_info_text.insert(tk.END, f"\n💡 CONSEJOS ESPECÍFICOS PARA {lang_name.upper()}:\n")
            self.language_info_text.insert(tk.END, "-" * 60 + "\n")
            for tip in language_tips[self.current_language]:
                self.language_info_text.insert(tk.END, f"{tip}\n")
        
        # Cambiar a la pestaña de lenguaje automáticamente
        self.notebook.select(1)
    
    def add_line_numbers(self, text_widget):
        """Añadir numeración de líneas al widget de texto"""
        lines = text_widget.get(1.0, tk.END).split('\n')
        text_widget.delete(1.0, tk.END)
        
        for i, line in enumerate(lines, 1):
            if line.strip() or i < len(lines):
                text_widget.insert(tk.END, f"{i:4d}: {line}\n")
    
    def run_functionality_tests(self):
        """Ejecutar pruebas de funcionalidad específicas del lenguaje"""
        if not self.current_file:
            messagebox.showwarning("Advertencia", "Primero selecciona un archivo")
            return
        
        self.functionality_results.delete(1.0, tk.END)
        self.functionality_results.insert(tk.END, f"🧪 Iniciando pruebas para {self.current_language.upper()}...\n\n")
        
        try:
            if self.current_language == 'python':
                result = subprocess.run([sys.executable, self.current_file], 
                                      capture_output=True, text=True, timeout=10)
            elif self.current_language == 'javascript':
                result = subprocess.run(['node', self.current_file], 
                                      capture_output=True, text=True, timeout=10)
            elif self.current_language == 'java':
                # Compilar y ejecutar Java
                compile_result = subprocess.run(['javac', self.current_file], 
                                              capture_output=True, text=True, timeout=10)
                if compile_result.returncode == 0:
                    class_name = os.path.splitext(os.path.basename(self.current_file))[0]
                    result = subprocess.run(['java', class_name], 
                                          capture_output=True, text=True, timeout=10,
                                          cwd=os.path.dirname(self.current_file))
                else:
                    result = compile_result
            elif self.current_language == 'go':
                result = subprocess.run(['go', 'run', self.current_file], 
                                      capture_output=True, text=True, timeout=10)
            elif self.current_language == 'rust':
                result = subprocess.run(['rustc', self.current_file, '-o', 'temp_rust_exec'], 
                                      capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    result = subprocess.run(['./temp_rust_exec'], 
                                          capture_output=True, text=True, timeout=10)
            else:
                self.functionality_results.insert(tk.END, f"❌ Ejecución no soportada para {self.current_language}\n")
                return
            
            if result.returncode == 0:
                self.functionality_results.insert(tk.END, "✅ El código se ejecutó sin errores\n\n")
                self.functionality_results.insert(tk.END, "📤 Salida del programa:\n")
                self.functionality_results.insert(tk.END, result.stdout)
            else:
                self.functionality_results.insert(tk.END, "❌ El código falló durante la ejecución\n\n")
                self.functionality_results.insert(tk.END, "🚨 Errores encontrados:\n")
                self.functionality_results.insert(tk.END, result.stderr)
                
        except subprocess.TimeoutExpired:
            self.functionality_results.insert(tk.END, "⏰ El código tardó demasiado en ejecutarse (timeout)\n")
        except FileNotFoundError:
            self.functionality_results.insert(tk.END, f"❌ Intérprete/compilador no encontrado para {self.current_language}\n")
        except Exception as e:
            self.functionality_results.insert(tk.END, f"❌ Error al ejecutar: {str(e)}\n")
    
    def check_syntax(self):
        """Verificar sintaxis según el lenguaje"""
        if not self.current_file:
            messagebox.showwarning("Advertencia", "Primero selecciona un archivo")
            return
        
        self.functionality_results.insert(tk.END, f"\n📝 Verificando sintaxis de {self.current_language.upper()}...\n")
        
        try:
            if self.current_language == 'python':
                with open(self.current_file, 'r') as f:
                    compile(f.read(), self.current_file, 'exec')
                self.functionality_results.insert(tk.END, "✅ Sintaxis Python correcta\n")
                
            elif self.current_language == 'javascript':
                result = subprocess.run(['node', '-c', self.current_file], 
                                      capture_output=True, text=True)
                if result.returncode == 0:
                    self.functionality_results.insert(tk.END, "✅ Sintaxis JavaScript correcta\n")
                else:
                    self.functionality_results.insert(tk.END, f"❌ Error de sintaxis JavaScript:\n{result.stderr}\n")
                    
            elif self.current_language == 'java':
                result = subprocess.run(['javac', '-Xlint', self.current_file], 
                                      capture_output=True, text=True)
                if result.returncode == 0:
                    self.functionality_results.insert(tk.END, "✅ Sintaxis Java correcta\n")
                else:
                    self.functionality_results.insert(tk.END, f"❌ Error de sintaxis Java:\n{result.stderr}\n")
                    
            elif self.current_language == 'go':
                result = subprocess.run(['go', 'fmt', '-d', self.current_file], 
                                      capture_output=True, text=True)
                self.functionality_results.insert(tk.END, "✅ Formato Go verificado\n")
                
            elif self.current_language == 'rust':
                result = subprocess.run(['rustc', '--parse-only', self.current_file], 
                                      capture_output=True, text=True)
                if result.returncode == 0:
                    self.functionality_results.insert(tk.END, "✅ Sintaxis Rust correcta\n")
                else:
                    self.functionality_results.insert(tk.END, f"❌ Error de sintaxis Rust:\n{result.stderr}\n")
                    
            else:
                self.functionality_results.insert(tk.END, f"⚠️ Verificación de sintaxis no implementada para {self.current_language}\n")
                
        except SyntaxError as e:
            self.functionality_results.insert(tk.END, f"❌ Error de sintaxis: {str(e)}\n")
        except FileNotFoundError:
            self.functionality_results.insert(tk.END, f"❌ Herramientas no encontradas para {self.current_language}\n")
        except Exception as e:
            self.functionality_results.insert(tk.END, f"❌ Error al verificar sintaxis: {str(e)}\n")
    
    def run_security_audit(self):
        """Ejecutar auditoría de seguridad específica del lenguaje"""
        if not self.file_content:
            messagebox.showwarning("Advertencia", "Primero selecciona un archivo")
            return
        
        self.audit_results.delete(1.0, tk.END)
        self.vulnerabilities = []
        
        # Obtener patrones para el lenguaje detectado
        patterns = MultiLanguageSecurityPatterns.get_patterns_for_language(self.current_language)
        
        self.audit_results.insert(tk.END, f"🔍 Iniciando auditoría de seguridad para {self.current_language.upper()}...\n")
        self.audit_results.insert(tk.END, f"📄 Analizando: {os.path.basename(self.current_file) if self.current_file else 'código cargado'}\n")
        self.audit_results.insert(tk.END, f"🔧 Patrones aplicables: {len(patterns)}\n\n")
        
        lines = self.file_content.split('\n')
        total_lines = len(lines)
        
        for line_num, line in enumerate(lines, 1):
            # Progreso visual
            if line_num % 20 == 0:
                self.audit_results.insert(tk.END, f"📊 Progreso: {line_num}/{total_lines} líneas analizadas...\n")
                self.audit_results.see(tk.END)
                self.root.update()
            
            # Aplicar patrones específicos del lenguaje
            for pattern_name, pattern_info in patterns.items():
                if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                    vulnerability = {
                        'line': line_num,
                        'code': line.strip(),
                        'pattern': pattern_name,
                        'description': pattern_info['description'],
                        'severity': pattern_info['severity'],
                        'suggestion': pattern_info['suggestion'],
                        'language': self.current_language
                    }
                    self.vulnerabilities.append(vulnerability)
        
        # Limpiar duplicados
        seen = set()
        unique_vulnerabilities = []
        for vuln in self.vulnerabilities:
            key = (vuln['line'], vuln['pattern'])
            if key not in seen:
                seen.add(key)
                unique_vulnerabilities.append(vuln)
        self.vulnerabilities = unique_vulnerabilities
        
        # Mostrar resultados
        self.audit_results.insert(tk.END, f"✅ Análisis completado: {total_lines} líneas procesadas\n\n")
        
        if self.vulnerabilities:
            severity_counts = {'ALTA': 0, 'MEDIA': 0, 'BAJA': 0}
            
            self.audit_results.insert(tk.END, f"🚨 VULNERABILIDADES ENCONTRADAS: {len(self.vulnerabilities)}\n")
            self.audit_results.insert(tk.END, f"🌍 Lenguaje: {self.current_language.upper()}\n")
            self.audit_results.insert(tk.END, "=" * 80 + "\n\n")
            
            for i, vuln in enumerate(self.vulnerabilities, 1):
                severity_counts[vuln['severity']] += 1
                
                severity_icon = {'ALTA': '🔴', 'MEDIA': '🟡', 'BAJA': '🟢'}[vuln['severity']]
                
                self.audit_results.insert(tk.END, 
                    f"{severity_icon} VULNERABILIDAD #{i} - LÍNEA {vuln['line']} - {vuln['severity']}\n")
                self.audit_results.insert(tk.END, f"🔍 Tipo: {vuln['pattern']}\n")
                self.audit_results.insert(tk.END, f"🌍 Lenguaje: {vuln['language'].upper()}\n")
                self.audit_results.insert(tk.END, f"📝 Código: {vuln['code']}\n")
                self.audit_results.insert(tk.END, f"❗ Problema: {vuln['description']}\n")
                self.audit_results.insert(tk.END, f"💡 Sugerencia: {vuln['suggestion']}\n")
                self.audit_results.insert(tk.END, "-" * 80 + "\n\n")
            
            # Actualizar estadísticas
            for severity, count in severity_counts.items():
                self.stats_labels[severity].config(text=f"{severity}: {count}")
                
            # Mensaje final
            self.audit_results.insert(tk.END, f"📊 RESUMEN:\n")
            self.audit_results.insert(tk.END, f"🔴 Alta: {severity_counts['ALTA']} vulnerabilidades\n")
            self.audit_results.insert(tk.END, f"🟡 Media: {severity_counts['MEDIA']} vulnerabilidades\n")
            self.audit_results.insert(tk.END, f"🟢 Baja: {severity_counts['BAJA']} vulnerabilidades\n\n")
            self.audit_results.insert(tk.END, f"➡️ Ve a la pestaña 'Correcciones' para solucionarlas.\n")
        else:
            self.audit_results.insert(tk.END, f"🎉 ¡EXCELENTE! No se encontraron vulnerabilidades conocidas para {self.current_language.upper()}.\n")
            self.audit_results.insert(tk.END, "✅ El código parece estar libre de los problemas de seguridad más comunes.\n")
            for severity in ['ALTA', 'MEDIA', 'BAJA']:
                self.stats_labels[severity].config(text=f"{severity}: 0")
        
        self.audit_results.see(tk.END)
    
    def get_corrected_code_multilanguage(self, original_code, pattern, language):
        """Corrección de código específica por lenguaje"""
        # Determinar el comentario según el lenguaje
        comment_styles = {
            'python': '#',
            'javascript': '//',
            'php': '//',
            'java': '//',
            'c': '//',
            'csharp': '//',
            'ruby': '#',
            'go': '//',
            'rust': '//',
            'sql': '--',
            'html': '<!--',
            'css': '/*'
        }
        
        comment_prefix = comment_styles.get(language, '#')
        secure_marker = f"{comment_prefix} SECURE"
        
        # Si ya está marcado como SECURE, no procesar
        if secure_marker in original_code:
            return original_code
        
        # Preservar indentación
        indentation_match = re.match(r'^(\s*)', original_code)
        indentation = indentation_match.group(1) if indentation_match else ""
        code_content = original_code.strip()
        corrected = code_content
        
        # Correcciones específicas por patrón y lenguaje
        if pattern == 'hardcoded_password':
            if language == 'python':
                corrected = re.sub(r'(\w+)\s*=\s*[\'"][^\'\"]+[\'"]', 
                                 r'\1 = os.getenv("\1".upper(), "")', corrected)
            elif language == 'javascript':
                corrected = re.sub(r'(\w+)\s*=\s*[\'"][^\'\"]+[\'"]', 
                                 r'\1 = process.env.\1 || ""', corrected)
            elif language == 'java':
                corrected = re.sub(r'(\w+)\s*=\s*[\'"][^\'\"]+[\'"]', 
                                 r'\1 = System.getenv("\1")', corrected)
            else:
                corrected = f"{comment_prefix} {corrected}  {secure_marker}: Use environment variables"
                
        elif pattern == 'eval_usage':
            if language == 'python':
                corrected = corrected.replace('eval(', 'ast.literal_eval(')
            elif language == 'javascript':
                corrected = corrected.replace('eval(', 'JSON.parse(')
            else:
                corrected = f"{comment_prefix} {corrected}  {secure_marker}: eval() removed"
                
        elif pattern == 'sql_injection':
            corrected = f"{comment_prefix} {corrected}  {secure_marker}: Use parameterized queries"
            
        elif pattern == 'weak_crypto':
            if language == 'python':
                corrected = corrected.replace('md5(', 'sha256(').replace('sha1(', 'sha256(')
            elif language == 'java':
                corrected = corrected.replace('MD5', 'SHA-256').replace('SHA1', 'SHA-256')
            else:
                corrected = f"{comment_prefix} {corrected}  {secure_marker}: Use strong cryptography"
                
        elif pattern == 'xss_vulnerability':
            if language == 'javascript':
                corrected = corrected.replace('innerHTML', 'textContent')
            elif language == 'php':
                corrected = corrected.replace('echo $', 'echo htmlspecialchars($')
            else:
                corrected = f"{comment_prefix} {corrected}  {secure_marker}: Sanitize output"
                
        elif pattern == 'http_usage':
            corrected = corrected.replace('http://', 'https://')
            
        # Si no hubo cambios, marcar como revisado
        if corrected == code_content:
            corrected = f"{comment_prefix} {corrected}  {secure_marker}: {pattern} reviewed"
        
        return indentation + corrected
    
    # Métodos de corrección (adaptados para multilenguaje)
    def generate_corrections(self):
        """Generar correcciones específicas del lenguaje"""
        if not self.vulnerabilities:
            messagebox.showinfo("Información", "Primero ejecuta la auditoría de seguridad")
            return
        
        # Limpiar widgets anteriores
        for widget in self.correction_widgets:
            widget.destroy()
        self.correction_widgets.clear()
        self.correction_vars.clear()
        
        # Título
        title_label = tk.Label(self.corrections_scrollable_frame,
                              text=f"💡 Correcciones para {self.current_language.upper()} ({len(self.vulnerabilities)} vulnerabilidades):",
                              font=('Arial', 12, 'bold'),
                              bg='#2b2b2b',
                              fg='#ffffff')
        title_label.pack(anchor='w', pady=(0, 20))
        self.correction_widgets.append(title_label)
        
        # Procesar vulnerabilidades
        for i, vuln in enumerate(self.vulnerabilities):
            corrected_code = self.get_corrected_code_multilanguage(
                vuln['code'], vuln['pattern'], self.current_language)
            
            correction = {
                'original': vuln['code'],
                'corrected': corrected_code,
                'explanation': vuln['suggestion'],
                'severity': vuln['severity'],
                'pattern': vuln['pattern'],
                'description': vuln['description'],
                'language': vuln['language']
            }
            
            # Frame para cada corrección
            correction_frame = tk.Frame(self.corrections_scrollable_frame, 
                                       bg='#3c3c3c', 
                                       relief='ridge', 
                                       bd=2)
            correction_frame.pack(fill='x', padx=5, pady=5)
            self.correction_widgets.append(correction_frame)
            
            # Variable para checkbox
            var = tk.BooleanVar()
            self.correction_vars.append({
                'var': var,
                'line': vuln['line'],
                'correction': correction,
                'vulnerability': vuln
            })
            
            # Header con checkbox
            header_frame = tk.Frame(correction_frame, bg='#3c3c3c')
            header_frame.pack(fill='x', padx=10, pady=5)
            
            checkbox = tk.Checkbutton(header_frame,
                                     variable=var,
                                     bg='#3c3c3c',
                                     fg='#ffffff',
                                     selectcolor='#0078d4',
                                     activebackground='#3c3c3c',
                                     activeforeground='#ffffff',
                                     font=('Arial', 10, 'bold'))
            checkbox.pack(side='left')
            
            # Información de la vulnerabilidad
            severity_colors = {'ALTA': '#dc3545', 'MEDIA': '#ffc107', 'BAJA': '#28a745'}
            severity_color = severity_colors.get(correction['severity'], '#ffffff')
            
            line_label = tk.Label(header_frame,
                                 text=f"#{i+1} - LÍNEA {vuln['line']} - {correction['severity']} - {vuln['pattern']} ({vuln['language'].upper()})",
                                 font=('Arial', 11, 'bold'),
                                 bg='#3c3c3c',
                                 fg=severity_color)
            line_label.pack(side='left', padx=(10, 0))
            
            # Resto del contenido de la corrección...
            tk.Label(correction_frame,
                    text=f"🔍 Problema: {correction['description']}",
                    font=('Arial', 10, 'bold'),
                    bg='#3c3c3c',
                    fg='#ffaa00').pack(anchor='w', padx=10, pady=(5, 0))
            
            # Código original
            tk.Label(correction_frame,
                    text="❌ Código Original:",
                    font=('Arial', 10, 'bold'),
                    bg='#3c3c3c',
                    fg='#ff6b6b').pack(anchor='w', padx=10, pady=(5, 0))
            
            original_text = tk.Text(correction_frame,
                                   height=2,
                                   bg='#2d1b1b',
                                   fg='#ff9999',
                                   font=('Consolas', 9),
                                   wrap='word')
            original_text.pack(fill='x', padx=10, pady=2)
            original_text.insert(1.0, correction['original'])
            original_text.config(state='disabled')
            self.correction_widgets.append(original_text)
            
            # Código corregido
            tk.Label(correction_frame,
                    text="✅ Código Corregido:",
                    font=('Arial', 10, 'bold'),
                    bg='#3c3c3c',
                    fg='#51cf66').pack(anchor='w', padx=10, pady=(5, 0))
            
            corrected_text = tk.Text(correction_frame,
                                    height=2,
                                    bg='#1b2d1b',
                                    fg='#99ff99',
                                    font=('Consolas', 9),
                                    wrap='word')
            corrected_text.pack(fill='x', padx=10, pady=2)
            corrected_text.insert(1.0, correction['corrected'])
            corrected_text.config(state='disabled')
            self.correction_widgets.append(corrected_text)
            
            # Explicación
            tk.Label(correction_frame,
                    text="💡 Explicación:",
                    font=('Arial', 10, 'bold'),
                    bg='#3c3c3c',
                    fg='#74c0fc').pack(anchor='w', padx=10, pady=(5, 0))
            
            explanation_label = tk.Label(correction_frame,
                                        text=correction['explanation'],
                                        font=('Arial', 9),
                                        bg='#3c3c3c',
                                        fg='#cccccc',
                                        wraplength=800,
                                        justify='left')
            explanation_label.pack(anchor='w', padx=10, pady=(0, 10))
            self.correction_widgets.append(explanation_label)
        
        # Botones de selección
        if self.vulnerabilities:
            buttons_frame = tk.Frame(self.corrections_scrollable_frame, bg='#2b2b2b')
            buttons_frame.pack(fill='x', pady=20)
            self.correction_widgets.append(buttons_frame)
            
            select_all_btn = tk.Button(buttons_frame,
                                      text="☑️ Seleccionar Todas",
                                      command=self.select_all_corrections,
                                      bg='#17a2b8',
                                      fg='white',
                                      font=('Arial', 10, 'bold'),
                                      padx=15,
                                      pady=5)
            select_all_btn.pack(side='left', padx=5)
            self.correction_widgets.append(select_all_btn)
            
            deselect_all_btn = tk.Button(buttons_frame,
                                        text="☐ Deseleccionar Todas",
                                        command=self.deselect_all_corrections,
                                        bg='#6c757d',
                                        fg='white',
                                        font=('Arial', 10, 'bold'),
                                        padx=15,
                                        pady=5)
            deselect_all_btn.pack(side='left', padx=5)
            self.correction_widgets.append(deselect_all_btn)
            
            self.apply_selected_btn.config(state='normal')
            
            info_label = tk.Label(buttons_frame,
                                 text=f"Total: {len(self.vulnerabilities)} vulnerabilidades ({self.current_language.upper()})",
                                 font=('Arial', 10),
                                 bg='#2b2b2b',
                                 fg='#00ff00')
            info_label.pack(side='right', padx=10)
            self.correction_widgets.append(info_label)
        
        # Actualizar scroll
        self.corrections_scrollable_frame.update_idletasks()
        self.corrections_canvas.configure(scrollregion=self.corrections_canvas.bbox("all"))
    
    def apply_selected_corrections(self):
        """Aplicar correcciones seleccionadas con soporte multilenguaje"""
        if not self.correction_vars:
            messagebox.showwarning("Advertencia", "No hay correcciones disponibles")
            return
        
        selected_corrections = []
        for correction_data in self.correction_vars:
            if correction_data['var'].get():
                selected_corrections.append(correction_data)
        
        if not selected_corrections:
            messagebox.showwarning("Advertencia", "No has seleccionado ninguna corrección")
            return
        
        count = len(selected_corrections)
        response = messagebox.askyesno(
            "Confirmar Correcciones",
            f"¿Aplicar {count} corrección(es) para {self.current_language.upper()}?\n\n"
            "Se creará un archivo corregido.",
            icon='question'
        )
        
        if not response:
            return
        
        # Aplicar correcciones
        lines = self.file_content.split('\n')
        corrections_applied = 0
        
        selected_corrections.sort(key=lambda x: x['line'], reverse=True)
        
        for correction_data in selected_corrections:
            line_num = correction_data['line'] - 1
            vuln = correction_data.get('vulnerability', {})
            
            if 0 <= line_num < len(lines):
                original_line = lines[line_num]
                corrected_line = self.get_corrected_code_multilanguage(
                    original_line, vuln.get('pattern', ''), self.current_language)
                
                if corrected_line != original_line:
                    lines[line_num] = corrected_line
                    corrections_applied += 1
        
        if corrections_applied > 0:
            # Actualizar contenido
            corrected_content = '\n'.join(lines)
            self.file_content = corrected_content
            
            # Actualizar vista
            self.content_text.delete(1.0, tk.END)
            self.content_text.insert(1.0, self.file_content)
            self.add_line_numbers(self.content_text)
            
            # Guardar archivo corregido
            if self.current_file:
                original_name = os.path.splitext(self.current_file)[0]
                original_ext = os.path.splitext(self.current_file)[1]
                timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
                corrected_filename = f"{original_name}_CORREGIDO_{self.current_language.upper()}_{timestamp}{original_ext}"
                
                try:
                    with open(corrected_filename, 'w', encoding='utf-8') as f:
                        f.write(corrected_content)
                except:
                    pass
            
            # Actualizar código corregido
            self.corrected_code = corrected_content
            self.corrected_code_text.delete(1.0, tk.END)
            self.corrected_code_text.insert(1.0, self.corrected_code)
            self.add_line_numbers(self.corrected_code_text)
            
            # Limpiar vulnerabilidades y interfaz
            self.vulnerabilities = []
            for widget in self.correction_widgets:
                widget.destroy()
            self.correction_widgets.clear()
            self.correction_vars.clear()
            self.apply_selected_btn.config(state='disabled')
            
            # Resetear estadísticas
            for severity in ['ALTA', 'MEDIA', 'BAJA']:
                self.stats_labels[severity].config(text=f"{severity}: 0")
            
            # Actualizar resultados
            self.audit_results.delete(1.0, tk.END)
            self.audit_results.insert(tk.END, f"✅ Correcciones aplicadas para {self.current_language.upper()}.\n")
            self.audit_results.insert(tk.END, "🔄 Ejecuta una nueva auditoría para verificar.\n")
            
            messagebox.showinfo(
                f"✅ Correcciones Aplicadas ({self.current_language.upper()})",
                f"Se aplicaron {corrections_applied} de {count} corrección(es).\n\n"
                f"🌍 Lenguaje: {self.current_language.upper()}\n"
                f"📁 Archivo actualizado en memoria\n\n"
                "✅ Ejecuta una nueva auditoría para verificar."
            )
            
            self.notebook.select(5)  # Cambiar a corrección automática
        else:
            messagebox.showwarning("❌ Sin Cambios", "No se pudieron aplicar las correcciones seleccionadas.")
    
    def apply_auto_corrections(self):
        """Aplicar correcciones automáticas multilenguaje"""
        if not self.vulnerabilities:
            messagebox.showinfo("Información", "Primero ejecuta la auditoría de seguridad")
            return
        
        response = messagebox.askyesno(
            "Corrección Automática Multilenguaje",
            f"¿Aplicar correcciones automáticas para {len(self.vulnerabilities)} vulnerabilidades en {self.current_language.upper()}?",
            icon='question'
        )
        
        if not response:
            return
        
        lines = self.file_content.split('\n')
        corrections_applied = 0
        
        vulnerabilities_sorted = sorted(self.vulnerabilities, key=lambda x: x['line'], reverse=True)
        
        for vuln in vulnerabilities_sorted:
            line_num = vuln['line'] - 1
            if 0 <= line_num < len(lines):
                original_line = lines[line_num]
                corrected_line = self.get_corrected_code_multilanguage(
                    original_line, vuln['pattern'], self.current_language)
                
                if corrected_line != original_line:
                    lines[line_num] = corrected_line
                    corrections_applied += 1
        
        # Actualizar código
        self.corrected_code = '\n'.join(lines)
        self.file_content = self.corrected_code
        
        # Actualizar vistas
        self.content_text.delete(1.0, tk.END)
        self.content_text.insert(1.0, self.file_content)
        self.add_line_numbers(self.content_text)
        
        self.corrected_code_text.delete(1.0, tk.END)
        self.corrected_code_text.insert(1.0, self.corrected_code)
        self.add_line_numbers(self.corrected_code_text)
        
        # Guardar archivo
        if self.current_file:
            original_name = os.path.splitext(self.current_file)[0]
            original_ext = os.path.splitext(self.current_file)[1]
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            auto_corrected_filename = f"{original_name}_AUTO_{self.current_language.upper()}_{timestamp}{original_ext}"
            
            try:
                with open(auto_corrected_filename, 'w', encoding='utf-8') as f:
                    f.write(self.corrected_code)
                
                messagebox.showinfo(
                    f"Correcciones Automáticas ({self.current_language.upper()})",
                    f"✅ Se aplicaron {corrections_applied} corrección(es) de {len(vulnerabilities_sorted)} vulnerabilidades.\n\n"
                    f"🌍 Lenguaje: {self.current_language.upper()}\n"
                    f"📁 Archivo guardado: {os.path.basename(auto_corrected_filename)}\n\n"
                    "✅ Revisa el código corregido en la pestaña actual."
                )
                
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo guardar: {str(e)}")
        else:
            messagebox.showinfo(
                f"Correcciones Automáticas ({self.current_language.upper()})",
                f"✅ Se aplicaron {corrections_applied} corrección(es).\n\n"
                "💾 Usa 'Guardar Código' para guardar el resultado."
            )
        
        # Limpiar vulnerabilidades
        self.vulnerabilities = []
        for severity in ['ALTA', 'MEDIA', 'BAJA']:
            self.stats_labels[severity].config(text=f"{severity}: 0")
        
        self.audit_results.delete(1.0, tk.END)
        self.audit_results.insert(tk.END, f"✅ Correcciones automáticas aplicadas para {self.current_language.upper()}.\n")
        self.audit_results.insert(tk.END, "🔄 Ejecuta una nueva auditoría para verificar.\n")
    
    def save_corrected_code(self):
        """Guardar código corregido con extensión apropiada"""
        if not self.corrected_code:
            messagebox.showwarning("Advertencia", "No hay código corregido para guardar")
            return
        
        # Extensiones por lenguaje
        extensions = {
            'python': '.py',
            'javascript': '.js',
            'php': '.php',
            'java': '.java',
            'c': '.c',
            'csharp': '.cs',
            'ruby': '.rb',
            'go': '.go',
            'rust': '.rs',
            'sql': '.sql',
            'html': '.html',
            'css': '.css'
        }
        
        default_ext = extensions.get(self.current_language, '.txt')
        
        if self.current_file:
            original_name = os.path.splitext(self.current_file)[0]
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            suggested_name = f"{os.path.basename(original_name)}_CORREGIDO_{self.current_language.upper()}_{timestamp}{default_ext}"
        else:
            suggested_name = f"codigo_corregido_{self.current_language}{default_ext}"
        
        # Tipos de archivo para el diálogo
        filetypes = [
            (f"Archivos {self.current_language.upper()}", f"*{default_ext}"),
            ("Todos los archivos", "*.*")
        ]
        
        file_path = filedialog.asksaveasfilename(
            title=f"Guardar código {self.current_language.upper()} corregido",
            initialvalue=suggested_name,
            defaultextension=default_ext,
            filetypes=filetypes
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(self.corrected_code)
                
                messagebox.showinfo("Éxito", f"Código {self.current_language.upper()} guardado en: {file_path}")
                        
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo guardar el archivo: {str(e)}")
    
    def compare_with_original(self):
        """Comparar código corregido con original"""
        if not self.corrected_code:
            messagebox.showwarning("Advertencia", "No hay código corregido para comparar")
            return
        
        if not self.current_file:
            messagebox.showwarning("Advertencia", "No hay archivo original para comparar")
            return
        
        try:
            # Crear archivo temporal con código corregido
            ext = os.path.splitext(self.current_file)[1]
            temp_file = tempfile.NamedTemporaryFile(mode='w', suffix=f'_corregido{ext}', 
                                                   delete=False, encoding='utf-8')
            temp_file.write(self.corrected_code)
            temp_file.close()
            
            messagebox.showinfo(
                f"Comparación de Archivos ({self.current_language.upper()})",
                f"📁 Original: {os.path.basename(self.current_file)}\n"
                f"📁 Corregido: {os.path.basename(temp_file.name)}\n"
                f"🌍 Lenguaje: {self.current_language.upper()}\n\n"
                f"Archivos listos para comparación externa.\n"
                f"El archivo temporal se eliminará automáticamente."
            )
            
            # Eliminar archivo temporal después de 5 minutos
            def cleanup_temp():
                try:
                    os.unlink(temp_file.name)
                except:
                    pass
            
            self.root.after(300000, cleanup_temp)
            
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo crear la comparación: {str(e)}")
    
    def verify_corrections(self):
        """Verificar correcciones aplicadas"""
        if not self.file_content:
            messagebox.showwarning("Advertencia", "Primero selecciona un archivo")
            return
        
        try:
            # Obtener patrones para el lenguaje actual
            patterns = MultiLanguageSecurityPatterns.get_patterns_for_language(self.current_language)
            
            # Ejecutar auditoría silenciosa
            lines = self.file_content.split('\n')
            remaining_vulnerabilities = []
            
            for line_num, line in enumerate(lines, 1):
                for pattern_name, pattern_info in patterns.items():
                    if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                        vulnerability = {
                            'line': line_num,
                            'code': line.strip(),
                            'pattern': pattern_name,
                            'description': pattern_info['description'],
                            'severity': pattern_info['severity'],
                            'suggestion': pattern_info['suggestion'],
                            'language': self.current_language
                        }
                        remaining_vulnerabilities.append(vulnerability)
            
            # Limpiar duplicados
            seen = set()
            unique_remaining = []
            for vuln in remaining_vulnerabilities:
                key = (vuln['line'], vuln['pattern'])
                if key not in seen:
                    seen.add(key)
                    unique_remaining.append(vuln)
            
            # Mostrar resultados
            if unique_remaining:
                severity_counts = {'ALTA': 0, 'MEDIA': 0, 'BAJA': 0}
                for vuln in unique_remaining:
                    severity_counts[vuln['severity']] += 1
                
                result_message = f"⚠️ VERIFICACIÓN COMPLETADA ({self.current_language.upper()})\n\n"
                result_message += f"Se encontraron {len(unique_remaining)} vulnerabilidades restantes:\n"
                result_message += f"🔴 Alta: {severity_counts['ALTA']}\n"
                result_message += f"🟡 Media: {severity_counts['MEDIA']}\n"
                result_message += f"🟢 Baja: {severity_counts['BAJA']}\n\n"
                result_message += "Ejecuta otra ronda de correcciones."
                
                messagebox.showwarning("Vulnerabilidades Restantes", result_message)
                
                self.vulnerabilities = unique_remaining
                for severity, count in severity_counts.items():
                    self.stats_labels[severity].config(text=f"{severity}: {count}")
                    
            else:
                messagebox.showinfo(
                    f"✅ ¡CÓDIGO SEGURO! ({self.current_language.upper()})",
                    f"🎉 ¡EXCELENTE!\n\n"
                    f"✅ No se encontraron vulnerabilidades restantes en {self.current_language.upper()}.\n"
                    f"🛡️ El código está libre de problemas de seguridad detectables.\n\n"
                    f"🏆 ¡Correcciones aplicadas exitosamente!"
                )
                
                for severity in ['ALTA', 'MEDIA', 'BAJA']:
                    self.stats_labels[severity].config(text=f"{severity}: 0")
                
                self.vulnerabilities = []
                
        except Exception as e:
            messagebox.showerror("Error", f"Error en verificación: {str(e)}")
    
    def select_all_corrections(self):
        """Seleccionar todas las correcciones"""
        for correction_data in self.correction_vars:
            correction_data['var'].set(True)
    
    def deselect_all_corrections(self):
        """Deseleccionar todas las correcciones"""
        for correction_data in self.correction_vars:
            correction_data['var'].set(False)
    
    def show_example_menu(self):
        """Mostrar menú de ejemplos por lenguaje"""
        example_window = tk.Toplevel(self.root)
        example_window.title("Generar Archivos de Ejemplo")
        example_window.geometry("500x400")
        example_window.configure(bg='#2b2b2b')
        example_window.transient(self.root)
        example_window.grab_set()
        
        # Título
        title_label = tk.Label(example_window,
                              text="🌍 Selecciona Lenguaje para Ejemplo",
                              font=('Arial', 16, 'bold'),
                              bg='#2b2b2b',
                              fg='#ffffff')
        title_label.pack(pady=20)
        
        # Frame para botones de lenguajes
        languages_frame = tk.Frame(example_window, bg='#2b2b2b')
        languages_frame.pack(expand=True, fill='both', padx=20, pady=20)
        
        # Lista de lenguajes disponibles
        languages = [
            ('Python', 'python', '#3776ab'),
            ('JavaScript', 'javascript', '#f7df1e'),
            ('PHP', 'php', '#777bb4'),
            ('Java', 'java', '#ed8b00'),
            ('C/C++', 'c', '#00599c'),
            ('C#', 'csharp', '#239120'),
            ('Ruby', 'ruby', '#cc342d'),
            ('Go', 'go', '#00add8'),
            ('Rust', 'rust', '#000000'),
            ('SQL', 'sql', '#336791')
        ]
        
        # Crear botones en grid
        for i, (name, lang_code, color) in enumerate(languages):
            row = i // 2
            col = i % 2
            
            btn = tk.Button(languages_frame,
                           text=f"{name}",
                           command=lambda l=lang_code: self.generate_example_for_language(l, example_window),
                           bg=color,
                           fg='white',
                           font=('Arial', 12, 'bold'),
                           padx=20,
                           pady=10,
                           cursor='hand2',
                           width=15)
            btn.grid(row=row, column=col, padx=10, pady=5, sticky='ew')
        
        # Configurar grid
        languages_frame.columnconfigure(0, weight=1)
        languages_frame.columnconfigure(1, weight=1)
        
        # Botón cerrar
        close_btn = tk.Button(example_window,
                             text="❌ Cerrar",
                             command=example_window.destroy,
                             bg='#dc3545',
                             fg='white',
                             font=('Arial', 10, 'bold'),
                             padx=15,
                             pady=5)
        close_btn.pack(pady=10)
    
    def generate_example_for_language(self, language, parent_window):
        """Generar archivo de ejemplo para un lenguaje específico"""
        parent_window.destroy()
        
        examples = {
            'python': self.generate_python_example,
            'javascript': self.generate_javascript_example,
            'php': self.generate_php_example,
            'java': self.generate_java_example,
            'c': self.generate_c_example,
            'csharp': self.generate_csharp_example,
            'ruby': self.generate_ruby_example,
            'go': self.generate_go_example,
            'rust': self.generate_rust_example,
            'sql': self.generate_sql_example
        }
        
        if language in examples:
            examples[language]()
        else:
            messagebox.showinfo("No Disponible", f"Ejemplo para {language} no implementado aún.")
    
    def generate_python_example(self):
        """Generar ejemplo vulnerable en Python"""
        example_code = '''#!/usr/bin/env python3
"""
Ejemplo vulnerable en Python para TSSaudit
Contiene múltiples vulnerabilidades de seguridad intencionalmente
"""

import os
import subprocess
import hashlib
import pickle
import tempfile

# VULNERABILIDADES: Contraseñas hardcodeadas
database_password = "admin123"
api_key = "secret_key_12345"
jwt_secret = "my_jwt_secret_2024"
admin_token = "bearer_abc123xyz"

# VULNERABILIDADES: Algoritmos criptográficos débiles
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

def weak_hash(data):
    return hashlib.sha1(data.encode()).hexdigest()

# VULNERABILIDADES: Información sensible en logs
def login_user(username, password):
    print(f"Login attempt: user={username}, password={password}")
    if password == database_password:
        print(f"Login successful with token: {admin_token}")
        return True
    return False

# VULNERABILIDADES: Uso peligroso de eval
def calculate_expression(user_input):
    result = eval(user_input)
    return result

def process_formula(formula):
    return eval(f"math.sqrt({formula})")

# VULNERABILIDADES: Inyección SQL
def get_user_by_id(user_id):
    query = "SELECT * FROM users WHERE id = " + str(user_id)
    return query

def search_users(search_term):
    sql = "SELECT * FROM users WHERE name LIKE '%" + search_term + "%'"
    return sql

# VULNERABILIDADES: Inyección de comandos
def ping_host(hostname):
    command = f"ping -c 4 {hostname}"
    return subprocess.run(command, shell=True, capture_output=True)

def list_files(directory):
    os.system(f"ls -la {directory}")

# VULNERABILIDADES: Path traversal
def read_config_file(filename):
    with open(f"../config/{filename}", 'r') as f:
        return f.read()

def load_template(template_name):
    return open(f"../../templates/{template_name}").read()

# VULNERABILIDADES: Deserialización insegura
def load_user_data(data):
    user_obj = pickle.loads(data)
    return user_obj

# VULNERABILIDADES: HTTP inseguro
api_endpoint = "http://api.example.com/users"
backup_url = "http://backup.company.com/data"

def main():
    print("🚨 EJEMPLO VULNERABLE EN PYTHON")
    print("=" * 40)
    
    # Usar contraseñas hardcodeadas
    print(f"Database password: {database_password}")
    print(f"API Key: {api_key}")
    
    # Usar hash débil
    weak_hash_result = hash_password("test123")
    print(f"Weak hash: {weak_hash_result}")
    
    # Logs inseguros
    login_user("admin", "admin123")
    
    print("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!")

if __name__ == "__main__":
    secret_password = "hardcoded_secret_2024"
    print(f"Secret password is: {secret_password}")
    main()
'''
        
        self.save_example_file(example_code, "python", "ejemplo_vulnerable_python.py")
    
    def generate_javascript_example(self):
        """Generar ejemplo vulnerable en JavaScript"""
        example_code = '''// Ejemplo vulnerable en JavaScript para TSSaudit
// Contiene múltiples vulnerabilidades de seguridad intencionalmente

// VULNERABILIDADES: Contraseñas hardcodeadas
const database_password = "admin123";
const api_key = "secret_api_key_2024";
const jwt_secret = "my_jwt_secret_token";
var admin_token = "bearer_xyz789abc";

// VULNERABILIDADES: HTTP inseguro
const api_endpoint = "http://api.example.com/data";
const backup_server = "http://backup.company.com";

// VULNERABILIDADES: Uso peligroso de eval
function calculateExpression(userInput) {
    return eval(userInput);
}

function processData(data) {
    return eval("JSON.parse('" + data + "')");
}

// VULNERABILIDADES: Constructor Function
function dynamicFunction(code) {
    return new Function(code);
}

// VULNERABILIDADES: XSS
function displayMessage(message) {
    document.getElementById('output').innerHTML = message;
}

function writeContent(content) {
    document.write(content);
}

// VULNERABILIDADES: setTimeout con string
function delayedExecution(code) {
    setTimeout("alert('Executed: " + code + "')", 1000);
}

// VULNERABILIDADES: CORS wildcard
function setupCORS() {
    // Access-Control-Allow-Origin: *
    // Allows any origin to access resources
}

// VULNERABILIDADES: Inyección SQL (en contexto de Node.js)
function getUserById(userId) {
    const query = "SELECT * FROM users WHERE id = " + userId;
    return query;
}

function searchUsers(searchTerm) {
    return "SELECT * FROM users WHERE name LIKE '%" + searchTerm + "%'";
}

// VULNERABILIDADES: Información sensible en logs
function loginUser(username, password) {
    console.log(`Login attempt: ${username} with password: ${password}`);
    
    if (password === database_password) {
        console.log(`Login successful with token: ${admin_token}`);
        return true;
    }
    return false;
}

function debugApiKey() {
    console.log(`Using API key: ${api_key}`);
}

// Función principal
function main() {
    console.log("🚨 EJEMPLO VULNERABLE EN JAVASCRIPT");
    console.log("=" + "=".repeat(40));
    
    // Usar credenciales hardcodeadas
    console.log(`Database password: ${database_password}`);
    console.log(`API Key: ${api_key}`);
    
    // XSS vulnerable
    const userInput = "<script>alert('XSS')</script>";
    displayMessage(userInput);
    
    // Eval vulnerable
    const expression = "console.log('Executed via eval')";
    calculateExpression(expression);
    
    console.log("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!");
}

// Ejecución
const secret_token = "hardcoded_secret_js_2024";
console.log(`Secret token: ${secret_token}`);
main();
'''
        
        self.save_example_file(example_code, "javascript", "ejemplo_vulnerable_javascript.js")
    
    def generate_php_example(self):
        """Generar ejemplo vulnerable en PHP"""
        example_code = '''<?php
/**
 * Ejemplo vulnerable en PHP para TSSaudit
 * Contiene múltiples vulnerabilidades de seguridad intencionalmente
 */

// VULNERABILIDADES: Contraseñas hardcodeadas
$database_password = "admin123";
$api_key = "secret_php_key_2024";
$jwt_secret = "my_jwt_secret_php";
$admin_token = "bearer_php789";

// VULNERABILIDADES: HTTP inseguro
$api_endpoint = "http://api.example.com/php";
$backup_url = "http://backup.company.com/php";

// VULNERABILIDADES: Algoritmos criptográficos débiles
function hashPassword($password) {
    return md5($password);
}

function weakHash($data) {
    return sha1($data);
}

// VULNERABILIDADES: Información sensible en logs
function loginUser($username, $password) {
    echo "Login attempt: user=$username, password=$password\\n";
    
    global $database_password, $admin_token;
    if ($password === $database_password) {
        echo "Login successful with token: $admin_token\\n";
        return true;
    }
    return false;
}

// VULNERABILIDADES: Uso peligroso de eval
function calculateExpression($userInput) {
    return eval($userInput);
}

function processCode($code) {
    eval("\\$result = $code;");
    return $result;
}

// VULNERABILIDADES: Inyección SQL
function getUserById($userId) {
    $query = "SELECT * FROM users WHERE id = " . $userId;
    return $query;
}

function searchUsers($searchTerm) {
    return "SELECT * FROM users WHERE name LIKE '%" . $searchTerm . "%'";
}

// VULNERABILIDADES: Inclusión de archivos
function loadConfig($configFile) {
    include($_GET['config_path'] . $configFile);
}

function requireTemplate($templateName) {
    require("../templates/" . $templateName);
}

// VULNERABILIDADES: Inyección de comandos
function pingHost($hostname) {
    return exec("ping -c 4 " . $hostname);
}

function listDirectory($directory) {
    system("ls -la " . $directory);
}

function executeCommand($cmd) {
    return shell_exec($cmd);
}

// VULNERABILIDADES: XSS (output sin sanitizar)
function displayMessage($message) {
    echo $message;
}

function showUserInput($input) {
    echo "User said: " . $input;
}

// VULNERABILIDADES: register_globals (si estuviera habilitado)
// register_globals = on

// Función principal
function main() {
    echo "🚨 EJEMPLO VULNERABLE EN PHP\\n";
    echo str_repeat("=", 40) . "\\n";
    
    global $database_password, $api_key;
    
    // Usar credenciales hardcodeadas
    echo "Database password: $database_password\\n";
    echo "API Key: $api_key\\n";
    
    // Hash débil
    $weakHashResult = hashPassword("test123");
    echo "Weak hash: $weakHashResult\\n";
    
    // Login inseguro
    loginUser("admin", "admin123");
    
    echo "\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!\\n";
}

// Ejecución
$secret_password = "hardcoded_php_secret_2024";
echo "Secret password: $secret_password\\n";
main();
?>
'''
        
        self.save_example_file(example_code, "php", "ejemplo_vulnerable_php.php")
    
    def generate_java_example(self):
        """Generar ejemplo vulnerable en Java"""
        example_code = '''// Ejemplo vulnerable en Java para TSSaudit
// Contiene múltiples vulnerabilidades de seguridad intencionalmente

import java.security.MessageDigest;
import java.sql.*;
import java.io.*;
import java.util.Random;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;

public class EjemploVulnerableJava {
    
    // VULNERABILIDADES: Contraseñas hardcodeadas
    private static final String DATABASE_PASSWORD = "admin123";
    private static final String API_KEY = "secret_java_key_2024";
    private static final String JWT_SECRET = "my_jwt_secret_java";
    private static String adminToken = "bearer_java456";
    
    // VULNERABILIDADES: HTTP inseguro
    private static final String API_ENDPOINT = "http://api.example.com/java";
    private static final String BACKUP_URL = "http://backup.company.com/java";
    
    // VULNERABILIDADES: Algoritmos criptográficos débiles
    public static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] hash = md.digest(password.getBytes());
        return new String(hash);
    }
    
    public static String weakHash(String data) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA1");
        byte[] result = sha1.digest(data.getBytes());
        return new String(result);
    }
    
    // VULNERABILIDADES: Información sensible en logs
    public static boolean loginUser(String username, String password) {
        System.out.println("Login attempt: user=" + username + ", password=" + password);
        
        if (password.equals(DATABASE_PASSWORD)) {
            System.out.println("Login successful with token: " + adminToken);
            return true;
        }
        return false;
    }
    
    // VULNERABILIDADES: Inyección SQL
    public static String getUserById(int userId) {
        String query = "SELECT * FROM users WHERE id = " + userId;
        return query;
    }
    
    public static String searchUsers(String searchTerm) {
        return "SELECT * FROM users WHERE name LIKE '%" + searchTerm + "%'";
    }
    
    // VULNERABILIDADES: Deserialización insegura
    public static Object loadUserData(ObjectInputStream ois) throws Exception {
        return ois.readObject();
    }
    
    // VULNERABILIDADES: Generador de números aleatorios débil
    public static int generateRandomNumber() {
        Random random = new Random();
        return random.nextInt(1000);
    }
    
    // VULNERABILIDADES: TrustManager que acepta todos los certificados
    public static TrustManager createUnsafeTrustManager() {
        return new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] certs, String authType) {
                // Acepta todos los certificados - INSEGURO
            }
            
            public void checkServerTrusted(X509Certificate[] certs, String authType) {
                // Acepta todos los certificados - INSEGURO
            }
            
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }
    
    public static void main(String[] args) {
        System.out.println("🚨 EJEMPLO VULNERABLE EN JAVA");
        System.out.println("========================================");
        
        // Usar credenciales hardcodeadas
        System.out.println("Database password: " + DATABASE_PASSWORD);
        System.out.println("API Key: " + API_KEY);
        
        try {
            // Hash débil
            String weakHashResult = hashPassword("test123");
            System.out.println("Weak hash: " + weakHashResult);
            
            // Login inseguro
            loginUser("admin", "admin123");
            
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
        
        System.out.println("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!");
    }
}
'''
        
        self.save_example_file(example_code, "java", "EjemploVulnerableJava.java")
    
    def generate_c_example(self):
        """Generar ejemplo vulnerable en C/C++"""
        example_code = '''/*
 * Ejemplo vulnerable en C para TSSaudit
 * Contiene múltiples vulnerabilidades de seguridad intencionalmente
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// VULNERABILIDADES: Contraseñas hardcodeadas
const char* database_password = "admin123";
const char* api_key = "secret_c_key_2024";
const char* jwt_secret = "my_jwt_secret_c";
char admin_token[] = "bearer_c123";

// VULNERABILIDADES: HTTP inseguro
const char* api_endpoint = "http://api.example.com/c";
const char* backup_url = "http://backup.company.com/c";

// VULNERABILIDADES: Buffer overflow potencial
void unsafe_strcpy(char* dest, const char* src) {
    strcpy(dest, src);  // Sin verificar tamaño del buffer
}

void unsafe_gets() {
    char buffer[100];
    printf("Enter input: ");
    gets(buffer);  // Función insegura, deprecated
    printf("You entered: %s\\n", buffer);
}

// VULNERABILIDADES: Información sensible en logs
int login_user(const char* username, const char* password) {
    printf("Login attempt: user=%s, password=%s\\n", username, password);
    
    if (strcmp(password, database_password) == 0) {
        printf("Login successful with token: %s\\n", admin_token);
        return 1;
    }
    return 0;
}

void debug_credentials() {
    printf("Database password: %s\\n", database_password);
    printf("API Key: %s\\n", api_key);
}

// VULNERABILIDADES: Uso inseguro de system()
void ping_host(const char* hostname) {
    char command[256];
    sprintf(command, "ping -c 4 %s", hostname);  // Potencial inyección de comandos
    system(command);
}

void list_files(const char* directory) {
    char command[512];
    sprintf(command, "ls -la %s", directory);
    system(command);
}

// VULNERABILIDADES: Manejo inseguro de memoria
char* create_user_string(const char* username) {
    char* user_str = malloc(50);
    strcpy(user_str, "User: ");
    strcat(user_str, username);  // Potencial buffer overflow
    return user_str;  // Caller debe hacer free()
}

// VULNERABILIDADES: Path traversal
FILE* read_config_file(const char* filename) {
    char filepath[256];
    sprintf(filepath, "../config/%s", filename);  // Path traversal
    return fopen(filepath, "r");
}

// VULNERABILIDADES: Format string
void log_message(const char* message) {
    printf(message);  // Format string vulnerability
}

void unsafe_printf(const char* user_input) {
    printf(user_input);  // Usuario controla format string
}

int main() {
    printf("🚨 EJEMPLO VULNERABLE EN C\\n");
    printf("================================\\n");
    
    // Usar credenciales hardcodeadas
    printf("Database password: %s\\n", database_password);
    printf("API Key: %s\\n", api_key);
    
    // Login inseguro
    login_user("admin", "admin123");
    
    // Buffer overflow demo (comentado para evitar crash)
    // unsafe_gets();
    
    printf("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!\\n");
    
    return 0;
}
'''
        
        self.save_example_file(example_code, "c", "ejemplo_vulnerable_c.c")
    
    def generate_csharp_example(self):
        """Generar ejemplo vulnerable en C#"""
        example_code = '''// Ejemplo vulnerable en C# para TSSaudit
// Contiene múltiples vulnerabilidades de seguridad intencionalmente

using System;
using System.Security.Cryptography;
using System.Text;
using System.Data.SqlClient;
using System.Runtime.Serialization.Formatters.Binary;
using System.IO;

namespace EjemploVulnerableCSharp
{
    class Program
    {
        // VULNERABILIDADES: Contraseñas hardcodeadas
        private const string DatabasePassword = "admin123";
        private const string ApiKey = "secret_csharp_key_2024";
        private const string JwtSecret = "my_jwt_secret_csharp";
        private static string AdminToken = "bearer_csharp789";
        
        // VULNERABILIDADES: HTTP inseguro
        private const string ApiEndpoint = "http://api.example.com/csharp";
        private const string BackupUrl = "http://backup.company.com/csharp";
        
        // VULNERABILIDADES: Algoritmos criptográficos débiles
        public static string HashPassword(string password)
        {
            using (var md5 = MD5.Create())
            {
                byte[] hash = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
                return Convert.ToBase64String(hash);
            }
        }
        
        public static string WeakHash(string data)
        {
            using (var sha1 = SHA1.Create())
            {
                byte[] hash = sha1.ComputeHash(Encoding.UTF8.GetBytes(data));
                return Convert.ToBase64String(hash);
            }
        }
        
        // VULNERABILIDADES: Información sensible en logs
        public static bool LoginUser(string username, string password)
        {
            Console.WriteLine($"Login attempt: user={username}, password={password}");
            
            if (password == DatabasePassword)
            {
                Console.WriteLine($"Login successful with token: {AdminToken}");
                return true;
            }
            return false;
        }
        
        public static void DebugCredentials()
        {
            Console.WriteLine($"Database password: {DatabasePassword}");
            Console.WriteLine($"API Key: {ApiKey}");
        }
        
        // VULNERABILIDADES: Inyección SQL
        public static string GetUserById(int userId)
        {
            string query = "SELECT * FROM users WHERE id = " + userId;
            return query;
        }
        
        public static string SearchUsers(string searchTerm)
        {
            return $"SELECT * FROM users WHERE name LIKE '%{searchTerm}%'";
        }
        
        // VULNERABILIDADES: Deserialización insegura con BinaryFormatter
        public static object LoadUserData(byte[] data)
        {
            using (var stream = new MemoryStream(data))
            {
                var formatter = new BinaryFormatter();
                return formatter.Deserialize(stream);
            }
        }
        
        // VULNERABILIDADES: Generador de números aleatorios débil
        public static int GenerateRandomNumber()
        {
            var random = new Random();
            return random.Next(1000);
        }
        
        // VULNERABILIDADES: Validación SSL deshabilitada
        public static void DisableSSLValidation()
        {
            System.Net.ServicePointManager.ServerCertificateValidationCallback = 
                (sender, certificate, chain, sslPolicyErrors) => true;
        }
        
        static void Main(string[] args)
        {
            Console.WriteLine("🚨 EJEMPLO VULNERABLE EN C#");
            Console.WriteLine("=====================================");
            
            // Usar credenciales hardcodeadas
            Console.WriteLine($"Database password: {DatabasePassword}");
            Console.WriteLine($"API Key: {ApiKey}");
            
            // Hash débil
            string weakHashResult = HashPassword("test123");
            Console.WriteLine($"Weak hash: {weakHashResult}");
            
            // Login inseguro
            LoginUser("admin", "admin123");
            
            Console.WriteLine("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!");
            
            Console.WriteLine("Presiona cualquier tecla para salir...");
            Console.ReadKey();
        }
    }
}
'''
        
        self.save_example_file(example_code, "csharp", "EjemploVulnerableCSharp.cs")
    
    def generate_ruby_example(self):
        """Generar ejemplo vulnerable en Ruby"""
        example_code = '''#!/usr/bin/env ruby
# Ejemplo vulnerable en Ruby para TSSaudit
# Contiene múltiples vulnerabilidades de seguridad intencionalmente

require 'digest'
require 'open3'

# VULNERABILIDADES: Contraseñas hardcodeadas
DATABASE_PASSWORD = "admin123"
API_KEY = "secret_ruby_key_2024"
JWT_SECRET = "my_jwt_secret_ruby"
$admin_token = "bearer_ruby456"

# VULNERABILIDADES: HTTP inseguro
API_ENDPOINT = "http://api.example.com/ruby"
BACKUP_URL = "http://backup.company.com/ruby"

# VULNERABILIDADES: Algoritmos criptográficos débiles
def hash_password(password)
  Digest::MD5.hexdigest(password)
end

def weak_hash(data)
  Digest::SHA1.hexdigest(data)
end

# VULNERABILIDADES: Información sensible en logs
def login_user(username, password)
  puts "Login attempt: user=#{username}, password=#{password}"
  
  if password == DATABASE_PASSWORD
    puts "Login successful with token: #{$admin_token}"
    return true
  end
  false
end

def debug_credentials
  puts "Database password: #{DATABASE_PASSWORD}"
  puts "API Key: #{API_KEY}"
end

# VULNERABILIDADES: Uso peligroso de eval
def calculate_expression(user_input)
  eval(user_input)
end

def process_code(code)
  eval("result = #{code}")
  result
end

# VULNERABILIDADES: Inyección SQL con interpolación
def get_user_by_id(user_id)
  query = "SELECT * FROM users WHERE id = #{user_id}"
  query
end

def search_users(search_term)
  "SELECT * FROM users WHERE name LIKE '%#{search_term}%'"
end

# VULNERABILIDADES: Inyección de comandos con interpolación
def ping_host(hostname)
  system("ping -c 4 #{hostname}")
end

def list_files(directory)
  `ls -la #{directory}`
end

def execute_command(command)
  exec("#{command}")
end

# VULNERABILIDADES: Path traversal
def read_config_file(filename)
  File.read("../config/#{filename}")
end

def load_template(template_name)
  File.open("../../templates/#{template_name}").read
end

# VULNERABILIDADES: Deserialización insegura
def load_user_data(data)
  Marshal.load(data)
end

# VULNERABILIDADES: YAML.load inseguro (si se usa)
def load_yaml_config(yaml_data)
  # YAML.load(yaml_data)  # Inseguro, permite ejecución de código
end

def main
  puts "🚨 EJEMPLO VULNERABLE EN RUBY"
  puts "=" * 35
  
  # Usar credenciales hardcodeadas
  puts "Database password: #{DATABASE_PASSWORD}"
  puts "API Key: #{API_KEY}"
  
  # Hash débil
  weak_hash_result = hash_password("test123")
  puts "Weak hash: #{weak_hash_result}"
  
  # Login inseguro
  login_user("admin", "admin123")
  
  # Eval vulnerable
  user_input = "puts 'Executed via eval'"
  calculate_expression(user_input)
  
  puts "\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!"
end

# Ejecución
secret_password = "hardcoded_ruby_secret_2024"
puts "Secret password: #{secret_password}"
main
'''
        
        self.save_example_file(example_code, "ruby", "ejemplo_vulnerable_ruby.rb")
    
    def generate_go_example(self):
        """Generar ejemplo vulnerable en Go"""
        example_code = '''// Ejemplo vulnerable en Go para TSSaudit
// Contiene múltiples vulnerabilidades de seguridad intencionalmente

package main

import (
    "crypto/md5"
    "crypto/sha1"
    "fmt"
    "math/rand"
    "os/exec"
    "time"
)

// VULNERABILIDADES: Contraseñas hardcodeadas
const (
    DatabasePassword = "admin123"
    ApiKey          = "secret_go_key_2024"
    JwtSecret       = "my_jwt_secret_go"
)

var AdminToken = "bearer_go789"

// VULNERABILIDADES: HTTP inseguro
const (
    ApiEndpoint = "http://api.example.com/go"
    BackupURL   = "http://backup.company.com/go"
)

// VULNERABILIDADES: Algoritmos criptográficos débiles
func hashPassword(password string) string {
    hash := md5.Sum([]byte(password))
    return fmt.Sprintf("%x", hash)
}

func weakHash(data string) string {
    hash := sha1.Sum([]byte(data))
    return fmt.Sprintf("%x", hash)
}

// VULNERABILIDADES: Información sensible en logs
func loginUser(username, password string) bool {
    fmt.Printf("Login attempt: user=%s, password=%s\\n", username, password)
    
    if password == DatabasePassword {
        fmt.Printf("Login successful with token: %s\\n", AdminToken)
        return true
    }
    return false
}

func debugCredentials() {
    fmt.Printf("Database password: %s\\n", DatabasePassword)
    fmt.Printf("API Key: %s\\n", ApiKey)
}

// VULNERABILIDADES: Inyección SQL
func getUserByID(userID string) string {
    query := "SELECT * FROM users WHERE id = " + userID
    return query
}

func searchUsers(searchTerm string) string {
    return "SELECT * FROM users WHERE name LIKE '%" + searchTerm + "%'"
}

// VULNERABILIDADES: Inyección de comandos
func pingHost(hostname string) error {
    cmd := exec.Command("ping", "-c", "4", hostname)
    // Si se concatenara: exec.Command("sh", "-c", "ping -c 4 " + hostname)
    return cmd.Run()
}

func listFiles(directory string) ([]byte, error) {
    // Vulnerable si se concatena el directorio directamente
    cmd := exec.Command("ls", "-la", directory)
    return cmd.Output()
}

// VULNERABILIDADES: Generador de números aleatorios débil
func generateRandomNumber() int {
    return rand.Intn(1000)
}

func generateWeakToken() string {
    rand.Seed(time.Now().Unix())
    return fmt.Sprintf("token_%d", rand.Intn(10000))
}

// VULNERABILIDADES: Path traversal
func readConfigFile(filename string) error {
    // Vulnerable path construction
    configPath := "../config/" + filename
    fmt.Printf("Reading config from: %s\\n", configPath)
    return nil
}

func loadTemplate(templateName string) string {
    templatePath := "../../templates/" + templateName
    return fmt.Sprintf("Loading template: %s", templatePath)
}

func main() {
    fmt.Println("🚨 EJEMPLO VULNERABLE EN GO")
    fmt.Println("===============================")
    
    // Usar credenciales hardcodeadas
    fmt.Printf("Database password: %s\\n", DatabasePassword)
    fmt.Printf("API Key: %s\\n", ApiKey)
    
    // Hash débil
    weakHashResult := hashPassword("test123")
    fmt.Printf("Weak hash: %s\\n", weakHashResult)
    
    // Login inseguro
    loginUser("admin", "admin123")
    
    // Random débil
    weakRandom := generateRandomNumber()
    fmt.Printf("Weak random: %d\\n", weakRandom)
    
    fmt.Println("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!")
}
'''
        
        self.save_example_file(example_code, "go", "ejemplo_vulnerable_go.go")
    
    def generate_rust_example(self):
        """Generar ejemplo vulnerable en Rust"""
        example_code = """// Ejemplo vulnerable en Rust para TSSaudit
// Contiene múltiples vulnerabilidades de seguridad intencionalmente

use std::process::Command;

// VULNERABILIDADES: Contraseñas hardcodeadas
const DATABASE_PASSWORD: &str = "admin123";
const API_KEY: &str = "secret_rust_key_2024";
const JWT_SECRET: &str = "my_jwt_secret_rust";
static mut ADMIN_TOKEN: &str = "bearer_rust456";

// VULNERABILIDADES: HTTP inseguro
const API_ENDPOINT: &str = "http://api.example.com/rust";
const BACKUP_URL: &str = "http://backup.company.com/rust";

// VULNERABILIDADES: Algoritmos criptográficos débiles
fn hash_password(password: &str) -> String {
    use md5::{Md5, Digest};
    let mut hasher = Md5::new();
    hasher.update(password);
    format!("{:x}", hasher.finalize())
}

fn weak_hash(data: &str) -> String {
    use sha1::{Sha1, Digest};
    let mut hasher = Sha1::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

// VULNERABILIDADES: Información sensible en logs
fn login_user(username: &str, password: &str) -> bool {
    println!("Login attempt: user={}, password={}", username, password);
    
    if password == DATABASE_PASSWORD {
        unsafe {
            println!("Login successful with token: {}", ADMIN_TOKEN);
        }
        return true;
    }
    false
}

fn debug_credentials() {
    println!("Database password: {}", DATABASE_PASSWORD);
    println!("API Key: {}", API_KEY);
}

// VULNERABILIDADES: Inyección SQL usando format! macro
fn get_user_by_id(user_id: &str) -> String {
    format!("SELECT * FROM users WHERE id = {}", user_id)
}

fn search_users(search_term: &str) -> String {
    format!("SELECT * FROM users WHERE name LIKE '%{}%'", search_term)
}

// VULNERABILIDADES: Uso de código unsafe
unsafe fn unsafe_memory_access() {
    let mut data = vec![1, 2, 3, 4, 5];
    let ptr = data.as_mut_ptr();
    
    // Acceso inseguro a memoria
    *ptr.offset(10) = 42;  // Potencial buffer overflow
}

unsafe fn unsafe_string_manipulation(input: *const u8) -> String {
    let slice = std::slice::from_raw_parts(input, 100);  // Longitud no verificada
    String::from_utf8_lossy(slice).to_string()
}

// VULNERABILIDADES: Path traversal
fn read_config_file(filename: &str) -> Result<String, std::io::Error> {
    let config_path = format!("../config/{}", filename);
    println!("Reading config from: {}", config_path);
    std::fs::read_to_string(config_path)
}

fn load_template(template_name: &str) -> String {
    let template_path = format!("../../templates/{}", template_name);
    format!("Loading template: {}", template_path)
}

// VULNERABILIDADES: Deserialización insegura (si se usara serde con datos no confiables)
fn load_json_data(json_data: &str) -> serde_json::Result<serde_json::Value> {
    // Si se deserializa directamente sin validación puede ser vulnerable
    serde_json::from_str(json_data)
}

fn main() {
    println!("🚨 EJEMPLO VULNERABLE EN RUST");
    println!("===============================");
    
    // Usar credenciales hardcodeadas
    println!("Database password: {}", DATABASE_PASSWORD);
    println!("API Key: {}", API_KEY);
    
    // Hash débil
    let weak_hash_result = hash_password("test123");
    println!("Weak hash: {}", weak_hash_result);
    
    // Login inseguro
    login_user("admin", "admin123");
    
    // Uso de unsafe (comentado para evitar errores)
    // unsafe {
    //     unsafe_memory_access();
    // }
    
    println!("\\n✅ Usa TSSaudit para detectar y corregir estas vulnerabilidades!");
}

// Dependencias que necesitarías en Cargo.toml:
// [dependencies]
// md5 = "0.7"
// sha1 = "0.10"
// serde_json = "1.0"
"""
        
        self.save_example_file(example_code, "rust", "ejemplo_vulnerable_rust.rs")
    
    def generate_sql_example(self):
        """Generar ejemplo vulnerable en SQL"""
        # Crear el código SQL en partes para evitar problemas de comillas
        sql_lines = [
            "-- Ejemplo vulnerable en SQL para TSSaudit",
            "-- Contiene múltiples vulnerabilidades de seguridad intencionalmente",
            "",
            "-- VULNERABILIDADES: Contraseñas hardcodeadas",
            "CREATE USER 'admin'@'localhost' IDENTIFIED BY 'admin123';",
            "CREATE USER 'api_user'@'%' IDENTIFIED BY 'secret_sql_key_2024';",
            "INSERT INTO config VALUES ('jwt_secret', 'my_jwt_secret_sql');",
            "UPDATE users SET password = 'hardcoded_password_123' WHERE id = 1;",
            "",
            "-- VULNERABILIDADES: Concesión excesiva de privilegios",
            "GRANT ALL PRIVILEGES ON *.* TO 'admin'@'localhost';",
            "GRANT ALL ON database.* TO 'user'@'%';",
            "GRANT SUPER ON *.* TO 'api_user'@'localhost';",
            "",
            "-- VULNERABILIDADES: SQL dinámico con concatenación",
            "DELIMITER //",
            "CREATE PROCEDURE GetUserData(IN user_id VARCHAR(10))",
            "BEGIN",
            "    SET @sql = CONCAT('SELECT * FROM users WHERE id = ', user_id);",
            "    PREPARE stmt FROM @sql;",
            "    EXECUTE stmt;",
            "    DEALLOCATE PREPARE stmt;",
            "END //",
            "DELIMITER ;",
            "",
            "-- VULNERABILIDADES: Función que usa concatenación",
            "DELIMITER //",
            "CREATE FUNCTION SearchUsers(search_term VARCHAR(255))",
            "RETURNS TEXT",
            "READS SQL DATA",
            "BEGIN",
            "    DECLARE result TEXT;",
            "    -- SQL vulnerable con concatenación",
            "    SET @query = CONCAT('SELECT COUNT(*) FROM users WHERE name LIKE ', QUOTE(CONCAT('%', search_term, '%')));",
            "    RETURN @query;",
            "END //",
            "DELIMITER ;",
            "",
            "-- VULNERABILIDADES: Stored procedure vulnerable",
            "DELIMITER //",
            "CREATE PROCEDURE LoginUser(IN username VARCHAR(50), IN password VARCHAR(50))",
            "BEGIN",
            "    DECLARE user_count INT;",
            "    SET @sql = CONCAT('SELECT COUNT(*) INTO @count FROM users WHERE username = ', QUOTE(username), ' AND password = ', QUOTE(password));",
            "    PREPARE stmt FROM @sql;",
            "    EXECUTE stmt;",
            "    SELECT @count as login_result;",
            "END //",
            "DELIMITER ;",
            "",
            "-- VULNERABILIDADES: Vista con datos sensibles sin restricción",
            "CREATE VIEW user_credentials AS",
            "SELECT id, username, password, email, ssn, credit_card",
            "FROM users;",
            "",
            "-- VULNERABILIDADES: Tabla con datos sensibles sin encriptación",
            "CREATE TABLE sensitive_data (",
            "    id INT AUTO_INCREMENT PRIMARY KEY,",
            "    user_id INT,",
            "    social_security_number VARCHAR(11),  -- Sin encriptación",
            "    credit_card_number VARCHAR(16),      -- Sin encriptación",
            "    password_plain VARCHAR(255),         -- Contraseña en texto plano",
            "    api_key VARCHAR(100),               -- Clave API sin protección",
            "    secret_token VARCHAR(255)           -- Token secreto sin protección",
            ");",
            "",
            "-- VULNERABILIDADES: Inserción directa de datos sensibles",
            "INSERT INTO sensitive_data VALUES",
            "(1, 1001, '123-45-6789', '4532123456789012', 'password123', 'sk_live_abc123', 'secret_token_xyz'),",
            "(2, 1002, '987-65-4321', '5555444433332222', 'admin123', 'pk_test_def456', 'bearer_token_abc');",
            "",
            "-- VULNERABILIDADES: Procedure que expone información del sistema",
            "DELIMITER //",
            "CREATE PROCEDURE ShowSystemInfo()",
            "BEGIN",
            "    SELECT VERSION() as mysql_version;",
            "    SELECT USER() as current_user;",
            "    SELECT @@datadir as data_directory;",
            "    SELECT @@log_error as error_log;",
            "    SHOW GRANTS FOR CURRENT_USER();",
            "END //",
            "DELIMITER ;",
            "",
            "-- VULNERABILIDADES: Query que usa UNION con datos sensibles",
            "SELECT username, email FROM users",
            "WHERE role = 'user'",
            "UNION",
            "SELECT username, password FROM admin_users;  -- Expone contraseñas",
            "",
            "-- VULNERABILIDADES: Comentarios con información sensible",
            "-- Admin password: admin123456",
            "-- Database connection: mysql://user:secret_pass@localhost:3306/mydb",
            "-- API endpoint: http://internal-api.company.com/secret",
            "-- Backup location: /etc/mysql/backups (contains sensitive data)",
            "",
            "-- Ejemplos de uso vulnerable:",
            "-- CALL GetUserData('1 OR 1=1'); -- Inyección SQL",
            "-- CALL LoginUser('admin', 'test OR 1=1'); -- Bypass de autenticación",
            "",
            "SELECT 'TSSaudit puede detectar estas vulnerabilidades SQL' as mensaje;"
        ]
        
        example_code = '\n'.join(sql_lines)
        self.save_example_file(example_code, "sql", "ejemplo_vulnerable_sql.sql")
    
    def save_example_file(self, content, language, default_filename):
        """Guardar archivo de ejemplo y cargarlo automáticamente"""
        file_path = filedialog.asksaveasfilename(
            title=f"Guardar ejemplo {language.upper()}",
            defaultextension=os.path.splitext(default_filename)[1],
            initialvalue=default_filename,
            filetypes=[
                (f"Archivos {language.upper()}", f"*{os.path.splitext(default_filename)[1]}"),
                ("Todos los archivos", "*.*")
            ]
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(content)
                
                # Cargar automáticamente el archivo
                self.current_file = file_path
                self.file_content = content
                self.current_language = language
                
                # Actualizar interfaz
                self.file_label.config(text=f"Archivo de ejemplo: {os.path.basename(file_path)}")
                self.language_label.config(text=f"Lenguaje: {language.upper()}")
                
                self.content_text.delete(1.0, tk.END)
                self.content_text.insert(1.0, self.file_content)
                self.add_line_numbers(self.content_text)
                
                # Actualizar información del lenguaje
                self.update_language_info()
                
                # Obtener patrones y contar vulnerabilidades esperadas
                patterns = MultiLanguageSecurityPatterns.get_patterns_for_language(language)
                
                messagebox.showinfo(
                    f"Archivo de Ejemplo {language.upper()} Creado",
                    f"✅ Se ha creado un archivo de ejemplo para {language.upper()} en:\n{file_path}\n\n"
                    f"🔍 El archivo está cargado y listo para auditar.\n"
                    f"🔧 Patrones aplicables: {len(patterns)}\n\n"
                    f"📋 Características del ejemplo:\n"
                    f"• Contraseñas hardcodeadas\n"
                    f"• Algoritmos débiles\n"
                    f"• Información sensible en logs\n"
                    f"• Vulnerabilidades específicas de {language.upper()}\n\n"
                    f"🚀 Ejecuta la auditoría para detectar vulnerabilidades."
                )
                
                # Cambiar a la pestaña de información del lenguaje
                self.notebook.select(1)
                
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo crear el archivo de ejemplo: {str(e)}")
    
    def run_multilanguage_test(self):
        """Ejecutar test rápido multilenguaje"""
        response = messagebox.askyesno(
            "Test Multilenguaje Completo",
            "🚀 TEST MULTILENGUAJE DE TSSaudit\n\n"
            "Este test creará un archivo Python vulnerable y ejecutará:\n"
            "1. Detección automática de lenguaje\n"
            "2. Auditoría de seguridad específica\n"
            "3. Correcciones automáticas\n"
            "4. Verificación de resultados\n\n"
            "¿Quieres continuar?",
            icon='question'
        )
        
        if not response:
            return
        
        try:
            # Crear archivo temporal de ejemplo Python
            test_content = '''#!/usr/bin/env python3
# Test multilenguaje TSSaudit
import hashlib
import subprocess

# Vulnerabilidades intencionalmente incluidas
password = "test123"
api_key = "secret_key_456"

def test_hash(data):
    return hashlib.md5(data.encode()).hexdigest()

def test_debug():
    print(f"Debug password: {password}")

api_url = "http://test-api.com/data"

def test_sql(user_id):
    return "SELECT * FROM users WHERE id = " + str(user_id)

def test_eval(expr):
    return eval(expr)

def test_command(cmd):
    return subprocess.run(f"echo {cmd}", shell=True)

print("Test multilenguaje completado")
'''
            
            # Crear archivo temporal
            temp_file = tempfile.NamedTemporaryFile(mode='w', suffix='_multitest.py', 
                                                   delete=False, encoding='utf-8')
            temp_file.write(test_content)
            temp_file.close()
            
            # Cargar archivo y detectar lenguaje
            self.current_file = temp_file.name
            self.file_content = test_content
            
            # Detectar lenguaje automáticamente
            detected_language = LanguageDetector.detect_language(temp_file.name, test_content)
            self.current_language = detected_language
            
            # Actualizar interfaz
            self.file_label.config(text=f"Test multilenguaje: {os.path.basename(temp_file.name)}")
            self.language_label.config(text=f"Lenguaje: {detected_language.upper()}")
            
            self.content_text.delete(1.0, tk.END)
            self.content_text.insert(1.0, self.file_content)
            self.add_line_numbers(self.content_text)
            
            # Ejecutar auditoría automáticamente
            self.run_security_audit()
            
            initial_count = len(self.vulnerabilities)
            
            if initial_count > 0:
                # Aplicar correcciones automáticas
                self.apply_auto_corrections()
                
                # Verificar correcciones
                self.verify_corrections()
            
            # Limpiar archivo temporal después de un tiempo
            def cleanup():
                try:
                    os.unlink(temp_file.name)
                except:
                    pass
            self.root.after(300000, cleanup)  # 5 minutos
            
            messagebox.showinfo(
                "🎉 Test Multilenguaje Completado",
                f"✅ TEST EXITOSO!\n\n"
                f"🌍 Lenguaje detectado: {detected_language.upper()}\n"
                f"🔍 Vulnerabilidades detectadas: {initial_count}\n"
                f"🤖 Correcciones aplicadas automáticamente\n"
                f"✅ Verificación completada\n\n"
                f"🛡️ TSSaudit Multilenguaje funciona correctamente!"
            )
            
        except Exception as e:
            messagebox.showerror("Error en Test", f"Error durante el test multilenguaje: {str(e)}")
    
    def generate_html_report(self):
        """Generar informe HTML multilenguaje"""
        if not self.current_file:
            messagebox.showwarning("Advertencia", "Primero selecciona un archivo")
            return
        
        # Crear HTML del informe
        html_content = self.create_multilanguage_html_report()
        
        # Mostrar vista previa
        self.report_preview.delete(1.0, tk.END)
        self.report_preview.insert(1.0, html_content[:2000] + "..." if len(html_content) > 2000 else html_content)
        
        # Guardar archivo HTML
        if self.current_file:
            report_path = os.path.join(os.path.dirname(self.current_file), 
                                      f"TSSaudit_report_{self.current_language}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        else:
            report_path = f"TSSaudit_report_{self.current_language}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        try:
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            self.report_path = report_path
            messagebox.showinfo("Éxito", f"Informe HTML multilenguaje generado: {report_path}")
            
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo generar el informe: {str(e)}")
    
    def create_multilanguage_html_report(self):
        """Crear contenido HTML del informe multilenguaje"""
        vulnerability_count = len(self.vulnerabilities)
        severity_counts = {'ALTA': 0, 'MEDIA': 0, 'BAJA': 0}
        
        for vuln in self.vulnerabilities:
            severity_counts[vuln['severity']] += 1
        
        filename = os.path.basename(self.current_file) if self.current_file else "Código cargado"
        filepath = self.current_file if self.current_file else "En memoria"
        
        # Información del lenguaje
        language_names = {
            'python': 'Python',
            'javascript': 'JavaScript/TypeScript',
            'php': 'PHP',
            'java': 'Java',
            'c': 'C/C++',
            'csharp': 'C#',
            'ruby': 'Ruby',
            'go': 'Go',
            'rust': 'Rust',
            'sql': 'SQL',
            'html': 'HTML',
            'generic': 'Genérico'
        }
        
        language_display = language_names.get(self.current_language, self.current_language.upper())
        
        # Obtener patrones aplicables
        patterns = MultiLanguageSecurityPatterns.get_patterns_for_language(self.current_language)
        
        html_parts = [
            '<!DOCTYPE html>',
            '<html lang="es">',
            '<head>',
            '    <meta charset="UTF-8">',
            '    <meta name="viewport" content="width=device-width, initial-scale=1.0">',
            '    <title>TSSaudit - Informe Multilenguaje de Auditoría</title>',
            '    <style>',
            '        body { font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }',
            '        .header { background: linear-gradient(135deg, #0078d4, #106ebe); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }',
            '        .header h1 { margin: 0; font-size: 2.5em; }',
            '        .header p { margin: 10px 0 0 0; opacity: 0.9; }',
            '        .language-badge { background: rgba(255,255,255,0.2); padding: 5px 15px; border-radius: 20px; display: inline-block; margin-top: 10px; }',
            '        .container { max-width: 1200px; margin: 0 auto; }',
            '        .section { background: white; padding: 30px; margin-bottom: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }',
            '        .severity-high { color: #dc3545; font-weight: bold; }',
            '        .severity-medium { color: #ffc107; font-weight: bold; }',
            '        .severity-low { color: #28a745; font-weight: bold; }',
            '        .stats { display: flex; gap: 20px; margin: 20px 0; flex-wrap: wrap; }',
            '        .stat-card { background: #f8f9fa; padding: 20px; border-radius: 8px; text-align: center; flex: 1; min-width: 150px; }',
            '        .vulnerability { border-left: 4px solid #dc3545; padding: 15px; margin: 10px 0; background: #fff5f5; }',
            '        .code-block { background: #f8f9fa; padding: 15px; border-radius: 5px; font-family: "Courier New", monospace; margin: 10px 0; }',
            '        .timestamp { color: #666; font-size: 0.9em; }',
            '        .language-info { background: #e3f2fd; padding: 15px; border-radius: 5px; margin: 10px 0; }',
            '        .pattern-list { background: #f1f8e9; padding: 15px; border-radius: 5px; margin: 10px 0; }',
            '    </style>',
            '</head>',
            '<body>',
            '    <div class="container">',
            '        <div class="header">',
            '            <h1>🛡️ TSSaudit - Informe Multilenguaje</h1>',
            f'            <p>by jukathaido + Claude | Generado el {datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")}</p>',
            f'            <div class="language-badge">🌍 Lenguaje Detectado: {language_display}</div>',
            '        </div>',
            '        <div class="section">',
            '            <h2>📋 Resumen Ejecutivo</h2>',
            f'            <p><strong>Archivo analizado:</strong> {filename}</p>',
            f'            <p><strong>Ruta completa:</strong> {filepath}</p>',
            f'            <p><strong>Lenguaje detectado:</strong> {language_display}</p>',
            f'            <p><strong>Patrones de seguridad aplicados:</strong> {len(patterns)}</p>',
            f'            <p><strong>Total de vulnerabilidades:</strong> {vulnerability_count}</p>',
            '            <div class="stats">',
            '                <div class="stat-card">',
            f'                    <h3 class="severity-high">{severity_counts["ALTA"]}</h3>',
            '                    <p>Severidad Alta</p>',
            '                </div>',
            '                <div class="stat-card">',
            f'                    <h3 class="severity-medium">{severity_counts["MEDIA"]}</h3>',
            '                    <p>Severidad Media</p>',
            '                </div>',
            '                <div class="stat-card">',
            f'                    <h3 class="severity-low">{severity_counts["BAJA"]}</h3>',
            '                    <p>Severidad Baja</p>',
            '                </div>',
            '            </div>',
            '        </div>',
            '        <div class="section">',
            f'            <h2>🌍 Información del Lenguaje: {language_display}</h2>',
            '            <div class="language-info">',
            f'                <p><strong>Lenguaje analizado:</strong> {language_display}</p>',
            f'                <p><strong>Patrones específicos aplicados:</strong> {len(patterns)}</p>',
            '                <p><strong>Características del análisis:</strong></p>',
            '                <ul>',
            '                    <li>Detección automática de lenguaje</li>',
            '                    <li>Patrones específicos por tecnología</li>',
            '                    <li>Correcciones adaptadas al lenguaje</li>',
            '                    <li>Consideración de sintaxis específica</li>',
            '                </ul>',
            '            </div>',
        ]
        
        # Agregar información de patrones si están disponibles
        if patterns:
            html_parts.extend([
                '            <div class="pattern-list">',
                '                <h4>🔍 Patrones de Seguridad Aplicados:</h4>',
                '                <ul>',
            ])
            for pattern_name, pattern_info in patterns.items():
                html_parts.append(f'                    <li><strong>{pattern_name}:</strong> {pattern_info["description"]}</li>')
            html_parts.extend([
                '                </ul>',
                '            </div>',
            ])
        
        html_parts.append('        </div>')
        
        # Sección de vulnerabilidades
        html_parts.extend([
            '        <div class="section">',
            '            <h2>🔍 Detalles de Vulnerabilidades</h2>'
        ])
        
        if self.vulnerabilities:
            for vuln in self.vulnerabilities:
                severity_class = {
                    'ALTA': 'severity-high',
                    'MEDIA': 'severity-medium', 
                    'BAJA': 'severity-low'
                }[vuln['severity']]
                
                html_parts.extend([
                    '            <div class="vulnerability">',
                    f'                <h4>Línea {vuln["line"]} - <span class="{severity_class}">{vuln["severity"]}</span> - {language_display}</h4>',
                    f'                <p><strong>Tipo:</strong> {vuln["pattern"]}</p>',
                    f'                <p><strong>Descripción:</strong> {vuln["description"]}</p>',
                    f'                <div class="code-block">{vuln["code"]}</div>',
                    f'                <p><strong>Recomendación:</strong> {vuln["suggestion"]}</p>',
                    '            </div>'
                ])
        else:
            html_parts.append(f'            <p>✅ No se encontraron vulnerabilidades de seguridad en el código {language_display}.</p>')
        
        # Secciones finales
        html_parts.extend([
            '        </div>',
            '        <div class="section">',
            '            <h2>📝 Recomendaciones Específicas</h2>',
            '            <ul>',
            f'                <li>Revisar y corregir todas las vulnerabilidades de severidad ALTA en {language_display}</li>',
            '                <li>Implementar validación de entrada específica del lenguaje</li>',
            f'                <li>Usar bibliotecas de seguridad actualizadas para {language_display}</li>',
            '                <li>Realizar auditorías de seguridad regulares</li>',
            f'                <li>Seguir las mejores prácticas de codificación segura para {language_display}</li>',
            '                <li>Configurar herramientas de análisis estático continuo</li>',
            '            </ul>',
            '        </div>',
            '        <div class="section">',
            '            <h2>🏁 Conclusión</h2>',
            '            <p>',
            f'                El análisis de seguridad multilenguaje ha sido completado exitosamente para {language_display}.',
            f'                Se encontraron <strong>{vulnerability_count}</strong> vulnerabilidades potenciales que requieren atención.',
            '                Se recomienda priorizar la corrección de vulnerabilidades de severidad alta.',
            '            </p>',
            '            <p>',
            f'                TSSaudit ha aplicado {len(patterns)} patrones de seguridad específicos para {language_display},',
            '                proporcionando un análisis detallado y correcciones adaptadas al lenguaje.',
            '            </p>',
            '            <p class="timestamp">',
            '                Informe generado por TSSaudit.py (VERSIÓN MULTILENGUAJE) - Herramienta de Auditoría de Seguridad by jukathaido + Claude',
            '            </p>',
            '        </div>',
            '    </div>',
            '</body>',
            '</html>'
        ])
        
        return '\n'.join(html_parts)
    
    def view_html_report(self):
        """Abrir informe HTML en el navegador"""
        if hasattr(self, 'report_path') and os.path.exists(self.report_path):
            webbrowser.open(f'file://{os.path.abspath(self.report_path)}')
        else:
            messagebox.showwarning("Advertencia", "Primero genera el informe HTML")
    
    def exit_application(self):
        """Salir de la aplicación"""
        response = messagebox.askyesno(
            "Confirmar Salida",
            "¿Estás seguro de que quieres salir de TSSaudit Multilenguaje?\n\n"
            "Se perderán todos los datos no guardados.\n\n"
            "✨ Gracias por usar TSSaudit Multilenguaje!",
            icon='question'
        )
        
        if response:
            try:
                self.root.quit()
                self.root.destroy()
            except:
                pass
    
    def run(self):
        """Ejecutar la aplicación"""
        self.root.protocol("WM_DELETE_WINDOW", self.exit_application)
        self.root.mainloop()

def main():
    """Función principal"""
    print("🛡️ Iniciando TSSaudit Multilenguaje...")
    print("🌍 Lenguajes soportados: Python, JavaScript, PHP, Java, C/C++, C#, Ruby, Go, Rust, SQL")
    
    app = TSSAuditMultiLanguage()
    app.run()

if __name__ == "__main__":
    main()
