// features/dashboard/components/TrendChart.jsx
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, Legend,
} from 'recharts';

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: '#131825',
      border: '1px solid rgba(255,255,255,0.08)',
      borderRadius: 8,
      padding: '10px 14px',
      fontSize: 13,
    }}>
      <p style={{ color: '#8892a4', marginBottom: 6, fontFamily: 'monospace' }}>{label}</p>
      {payload.map(p => (
        <p key={p.dataKey} style={{ color: p.color, margin: '2px 0' }}>
          {p.name}: <strong>{p.value}</strong>
        </p>
      ))}
    </div>
  );
};

export default function TrendChart({ data }) {
  const formatted = data.map(d => ({
    date: d._id?.slice(5) ?? d.date,  // "MM-DD"
    total: d.count ?? 0,
    fraud: d.fraud ?? 0,
  }));

  return (
    <ResponsiveContainer width="100%" height={220}>
      <AreaChart data={formatted} margin={{ top: 5, right: 5, bottom: 0, left: -20 }}>
        <defs>
          <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%"  stopColor="#00b4ff" stopOpacity={0.25} />
            <stop offset="95%" stopColor="#00b4ff" stopOpacity={0}    />
          </linearGradient>
          <linearGradient id="gradFraud" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%"  stopColor="#ff2d55" stopOpacity={0.3}  />
            <stop offset="95%" stopColor="#ff2d55" stopOpacity={0}    />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="rgba(255,255,255,0.04)" vertical={false} />
        <XAxis dataKey="date" stroke="#4a5568" tick={{ fontSize: 11, fontFamily: 'monospace' }} />
        <YAxis stroke="#4a5568" tick={{ fontSize: 11 }} allowDecimals={false} />
        <Tooltip content={<CustomTooltip />} />
        <Legend
          wrapperStyle={{ fontSize: 12, color: '#8892a4', paddingTop: 12 }}
        />
        <Area
          type="monotone" dataKey="total" name="Total Scans"
          stroke="#00b4ff" strokeWidth={2}
          fill="url(#gradTotal)" dot={false}
        />
        <Area
          type="monotone" dataKey="fraud" name="Fraud Detected"
          stroke="#ff2d55" strokeWidth={2}
          fill="url(#gradFraud)" dot={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
