import { EyeOff } from "lucide-react";
import type { ScanReportResponse } from "../../types/api";
import { Card } from "../../components/ui/Card";

export function SitePreviewCard({ preview }: { preview: ScanReportResponse["preview"] }) {
  return (
    <Card>
      <h3 className="text-base font-bold text-[#071B50]">Site Preview</h3>
      {preview.available && preview.screenshot_data_url ? (
        <div className="mt-3 overflow-hidden rounded-xl border border-[#E8E7F2]">
          <img
            src={preview.screenshot_data_url}
            alt="Isolated browser render preview"
            className="w-full object-cover"
          />
        </div>
      ) : (
        <div className="mt-3 rounded-xl border border-dashed border-[#C7D2FE] bg-gradient-to-b from-[#F8F9FF] to-[#F2F4FE] px-5 py-7 text-center">
          <EyeOff className="mx-auto mb-2.5 h-6 w-6 text-[#64748B]" aria-hidden="true" />
          <div className="text-sm font-bold text-[#071B50]">
            Preview not captured in this version
          </div>
          <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-[#51607E]">
            {preview.reason}
          </p>
        </div>
      )}
    </Card>
  );
}
