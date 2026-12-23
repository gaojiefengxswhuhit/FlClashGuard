#pragma once
#include "guard.h"
#include <d2d1.h>
#include <dwrite.h>
#include <wrl/client.h>
#include <cmath>
#pragma comment(lib,"d2d1.lib")
#pragma comment(lib,"dwrite.lib")

// Shapes and labels share a native-pixel backing store. No stretched text bitmap.
namespace panel_text {
using Microsoft::WRL::ComPtr;
struct Label {
    wstring value;
    float x,y,w,h,size;
    DWORD color;
    bool bold;
    int align;
    const wchar_t* face;
    bool wrap=false;
};
inline std::vector<Label>* collecting=nullptr;
inline bool usedDirectWrite=false;
struct Renderer {
    ComPtr<ID2D1Factory> factory;
    ComPtr<IDWriteFactory> fonts;
    ComPtr<ID2D1DCRenderTarget> target;
    Renderer(){
        D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,factory.GetAddressOf());
        DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED,__uuidof(IDWriteFactory),
            reinterpret_cast<IUnknown**>(fonts.GetAddressOf()));
    }
    bool paint(HDC dc,int w,int h,float scale,const std::vector<Label>& labels){
        if(!factory||!fonts)return false;
        if(!target){
            auto props=D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_SOFTWARE,
                D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM,D2D1_ALPHA_MODE_IGNORE),96,96);
            if(FAILED(factory->CreateDCRenderTarget(&props,&target)))return false;
        }
        RECT all={0,0,w,h};
        if(FAILED(target->BindDC(dc,&all)))return false;
        ComPtr<ID2D1SolidColorBrush> brush;
        if(FAILED(target->CreateSolidColorBrush(D2D1::ColorF(0),&brush)))return false;
        target->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
        target->BeginDraw();
        auto px=[&](float v){return std::round(v*scale);};
        bool ok=true;
        for(const auto& l:labels){
            ComPtr<IDWriteTextFormat> format;
            if(FAILED(fonts->CreateTextFormat(l.face,nullptr,l.bold?DWRITE_FONT_WEIGHT_BOLD:DWRITE_FONT_WEIGHT_NORMAL,
                 DWRITE_FONT_STYLE_NORMAL,DWRITE_FONT_STRETCH_NORMAL,px(l.size),L"zh-CN",&format))){
                ok=false;break;
            }
            format->SetTextAlignment(l.align==2?DWRITE_TEXT_ALIGNMENT_TRAILING:
                l.align==1?DWRITE_TEXT_ALIGNMENT_CENTER:DWRITE_TEXT_ALIGNMENT_LEADING);
            format->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
            if(!l.wrap)format->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            ComPtr<IDWriteInlineObject> ellipsis;
            if(SUCCEEDED(fonts->CreateEllipsisTrimmingSign(format.Get(),&ellipsis))){
                DWRITE_TRIMMING trim={DWRITE_TRIMMING_GRANULARITY_CHARACTER,0,0};
                format->SetTrimming(&trim,ellipsis.Get());
            }
            brush->SetColor(D2D1::ColorF(l.color&0xffffffu));
            auto box=D2D1::RectF(px(l.x),px(l.y),px(l.x+l.w),px(l.y+l.h));
            target->DrawText(l.value.c_str(),UINT32(l.value.size()),format.Get(),box,brush.Get(),D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }
        if(FAILED(target->EndDraw())){target.Reset();return false;}
        return ok;
    }
};
inline std::unique_ptr<Renderer> renderer;
struct Surface {
    HDC dc=CreateCompatibleDC(nullptr);
    HBITMAP bitmap=nullptr;
    HGDIOBJ original=nullptr;
    BYTE* bits=nullptr;
    Surface(int width,int height){
        BITMAPINFO info={};
        info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);info.bmiHeader.biPlanes=1;
        info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
        info.bmiHeader.biWidth=width;info.bmiHeader.biHeight=-height;
        void* memory=nullptr;
        if(dc)bitmap=CreateDIBSection(dc,&info,DIB_RGB_COLORS,&memory,nullptr,0);
        if(bitmap){original=SelectObject(dc,bitmap);bits=static_cast<BYTE*>(memory);}
    }
    ~Surface(){
        if(original)SelectObject(dc,original);
        if(bitmap)DeleteObject(bitmap);
        if(dc)DeleteDC(dc);
    }
    Surface(const Surface&)=delete;
    Surface& operator=(const Surface&)=delete;
};
}
