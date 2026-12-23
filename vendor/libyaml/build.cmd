@echo off
setlocal
rem libyaml 0.2.5, upstream License in this directory. Build a static parser.
if not exist build\yaml mkdir build\yaml
cl /nologo /TC /O2 /MT /guard:cf /utf-8 /w /DYAML_DECLARE_STATIC /DYAML_VERSION_MAJOR=0 /DYAML_VERSION_MINOR=2 /DYAML_VERSION_PATCH=5 /DYAML_VERSION_STRING=\"0.2.5\" /Ivendor\libyaml\include /c vendor\libyaml\src\*.c /Fo:build\yaml\
if errorlevel 1 exit /b 1
lib /nologo /out:build\yaml.lib build\yaml\*.obj
exit /b %errorlevel%
